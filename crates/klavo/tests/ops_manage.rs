mod common;

use common::fake_agent::{Calls, FakeAgent, proof, seeded_key};
use common::repo::TempRepo;
use common::secrets::{encrypt_with_kms, encrypt_yaml, sops_binary, sops_ini};
use klavo::Error;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::config::{Group, Klavo, Person, SopsYaml};
use klavo::files::FileState;
use klavo::key::{Salt, derive};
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
    let salt = Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap();
    let derived = derive(&mut a, &agent_key(&key), &salt).unwrap();
    Person {
        salt: Some(salt),
        name: name.into(),
        proof: Some(proof(&key, &derived.recipient, &derived.salt)),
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
        sops: &mut klavo::sops::LazySops::ready(common::sops()),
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

/// A file encrypted for the given people's age keys.
fn secret_for(repo: &TempRepo, path: &str, people: &[&Person]) {
    let keys: Vec<String> = people.iter().map(|p| p.age.clone()).collect();
    repo.write(
        path,
        &common::secrets::encrypt_for_keys(
            klavo::sops::format::Format::Yaml,
            "a: b\n",
            &klavo::sops::format::Rules::sops_default(),
            &keys,
        ),
    );
}

/// ana and ben in `default` (`secrets/**`), as after `init`.
fn init_like() -> TempRepo {
    let repo = TempRepo::new();
    let mut k = Klavo::new();
    k.add_person(person("ana", 1)).unwrap();
    k.add_person(person("ben", 2)).unwrap();
    k.add_group(Group {
        name: "default".into(),
        paths: vec!["secrets/**".into()],
        members: vec!["ana".into(), "ben".into()],
    })
    .unwrap();
    repo.write(".sops.yaml", &SopsYaml::new_file(&k).unwrap());
    repo.write("secrets/README.md", "# Secrets\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "init"]);
    repo.git(&["push"]);
    repo
}

#[test]
fn remove_lists_readable_files() {
    let repo = team();
    let (ana, ben) = (person("ana", 1), person("ben", 2));
    secret_for(&repo, "staging/b.yaml", &[&ana, &ben]);
    secret_for(&repo, "staging/a.yaml", &[&ana, &ben]);
    secret_for(&repo, "staging/not-ben.yaml", &[&ana]);
    secret_for(&repo, "prod/c.yaml", &[&ana]);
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
    let done = run(&repo, &mut u, |ctx| {
        ops::grant(ctx, "ben", &groups(&["prod"]), false)
    })
    .unwrap();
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
    let err = run(&repo, &mut u, |ctx| {
        ops::revoke(ctx, "ana", &groups(&["prod"]), false)
    })
    .unwrap_err();
    assert!(matches!(err, Error::LastMember { .. }), "{err}");
    let done = run(&repo, &mut u, |ctx| {
        ops::revoke(ctx, "ben", &groups(&["staging"]), false)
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
    let err = run(&repo, &mut u, |ctx| {
        ops::grant(ctx, "ben", &groups(&["stagin"]), false)
    })
    .unwrap_err();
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
        ops::group_add(ctx, "payments", &globs, &[], false, false)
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
        ops::group_add(ctx, "payments", &globs, &[], false, false)
    })
    .unwrap_err();
    assert!(
        matches!(&err, Error::NeedsFlag { flag } if flag == "--member"),
        "{err}"
    );
    // An explicit member needs no key.
    let members = vec!["ben".to_string()];
    run(&repo, &mut none, |ctx| {
        ops::group_add(ctx, "payments", &globs, &members, false, false)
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
        ops::group_add(ctx, "all", &globs, &[], false, false)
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
        ops::group_add(ctx, "deploy", &globs, &[], false, false)
    })
    .unwrap_err();
    match err {
        Error::NonAgeInGroup { group, file, why } => {
            assert_eq!(group, "deploy");
            assert_eq!(file, "deploy/kms.yaml");
            assert!(why.contains("KMS"), "{why}");
        }
        e => panic!("{e}"),
    }
    // Editing an existing group's patterns checks the same way.
    let globs = vec!["staging/**".to_string(), "deploy/**".to_string()];
    let err = run(&repo, &mut u, |ctx| {
        ops::group_edit(ctx, "staging", &globs, None, false)
    })
    .unwrap_err();
    assert!(matches!(err, Error::NonAgeInGroup { .. }), "{err}");
}

/// A file refused only for INI syntax Klavo can't check says so.
#[test]
fn group_refuses_ini_file_with_syntax_klavo_cant_check() {
    let repo = team();
    let ana = age::x25519::Identity::generate().to_public().to_string();
    repo.write(
        "deploy/app.ini",
        &common::secrets::sops_ini_with_multiline_value(&[ana]),
    );
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "ini"]);
    let mut u = unlock_with(&[1]);
    let globs = vec!["deploy/**".to_string()];
    let err = run(&repo, &mut u, |ctx| {
        ops::group_add(ctx, "deploy", &globs, &[], false, false)
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("INI syntax Klavo can't check"), "{err}");
    assert!(!err.contains("KMS"), "{err}");
}

#[test]
fn group_edit_changes_paths() {
    let repo = team();
    let mut u = unlock_with(&[1]);
    let globs = vec!["stg/**".to_string()];
    let done = run(&repo, &mut u, |ctx| {
        ops::group_edit(ctx, "staging", &globs, None, false)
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

#[test]
fn could_read_is_only_what_they_can_read() {
    let repo = init_like();
    let (ana, ben) = (person("ana", 1), person("ben", 2));
    secret_for(&repo, "secrets/both.yaml", &[&ana, &ben]);
    secret_for(&repo, "secrets/ana-only.yaml", &[&ana]);
    repo.write("secrets/plain.yaml", "a: b\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "files"]);
    let mut u = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| ops::remove(ctx, "ben", false)).unwrap();
    assert_eq!(done.could_read, vec!["secrets/both.yaml"]);
}

#[test]
fn readme_is_not_a_group_file() {
    let repo = init_like();
    let mut u = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| ops::remove(ctx, "ben", false)).unwrap();
    assert!(done.could_read.is_empty(), "{:?}", done.could_read);

    let repo = init_like();
    let mut k = klavo_on_disk(&repo);
    k.add_group(Group {
        name: "extra".into(),
        paths: vec!["extra/**".into()],
        members: vec!["ana".into()],
    })
    .unwrap();
    let text = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    repo.write(
        ".sops.yaml",
        &SopsYaml::parse(&text).unwrap().with_klavo(&k).unwrap(),
    );
    repo.git(&["commit", "-am", "extra"]);
    // Removing `default` is fine: its only file is the README.
    run(&repo, &mut u, |ctx| {
        ops::group_remove(ctx, "default", false)
    })
    .unwrap();
}

#[test]
fn plaintext_file_blocks_group_removal() {
    let repo = init_like();
    repo.write("secrets/staging/plain.yaml", "a: b\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "plain"]);
    let mut u = unlock_with(&[1]);
    let err = run(&repo, &mut u, |ctx| {
        ops::group_remove(ctx, "default", false)
    })
    .unwrap_err();
    match err {
        Error::GroupHasFiles { files, .. } => assert_eq!(files, vec!["secrets/staging/plain.yaml"]),
        e => panic!("{e}"),
    }
}

#[test]
fn remove_lists_files_in_other_formats() {
    let repo = init_like();
    let (ana, ben) = (person("ana", 1), person("ben", 2));
    repo.write(
        "secrets/tls.key",
        &sops_binary("key\n", &[ana.age.clone(), ben.age.clone()]),
    );
    repo.write("secrets/app.ini", &sops_ini(std::slice::from_ref(&ana.age)));
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "files"]);
    let mut u = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| ops::remove(ctx, "ben", false)).unwrap();
    assert_eq!(done.could_read, vec!["secrets/tls.key"]);
}

/// Sync re-keys INI and binary sops files like any other, so a group may
/// take them in: those that need it show up in the plan, the rest are up to
/// date.
#[test]
fn group_accepts_ini_and_binary_sops_files() {
    let repo = team();
    let (ana, ben) = (person("ana", 1), person("ben", 2));
    // Already for exactly the new group's members.
    repo.write(
        "deploy/tls.key",
        &sops_binary("key\n", std::slice::from_ref(&ana.age)),
    );
    // Also for ben, who won't be in the group.
    repo.write(
        "deploy/app.ini",
        &sops_ini(&[ana.age.clone(), ben.age.clone()]),
    );
    // For staging's members, but outside its paths so far.
    repo.write(
        "extra/cert.key",
        &sops_binary("cert\n", &[ana.age.clone(), ben.age.clone()]),
    );
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "files"]);
    let mut u = unlock_with(&[1]);
    let globs = vec!["deploy/**".to_string()];
    run(&repo, &mut u, |ctx| {
        ops::group_add(ctx, "deploy", &globs, &["ana".to_string()], false, false)
    })
    .unwrap();
    let globs = vec!["staging/**".to_string(), "extra/**".to_string()];
    run(&repo, &mut u, |ctx| {
        ops::group_edit(ctx, "staging", &globs, None, false)
    })
    .unwrap();

    let state = |path: &str| {
        let status = run(&repo, &mut unlock_with(&[1]), ops::status).unwrap();
        status
            .files
            .into_iter()
            .find(|f| f.path == path)
            .map(|f| f.state)
    };
    assert_eq!(state("deploy/tls.key"), Some(FileState::UpToDate));
    assert_eq!(state("extra/cert.key"), Some(FileState::UpToDate));
    let p = run(&repo, &mut u, |ctx| ops::plan(ctx, false)).unwrap();
    assert!(p.blocked.is_empty() && p.unreadable.is_empty(), "{p:?}");
    let planned: Vec<&str> = p.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(planned, ["deploy/app.ini"]);
    assert_eq!(p.files[0].loses.len(), 1, "{p:?}");
    assert_eq!(p.files[0].loses[0].key, ben.age);
}

/// Makes every commit in `repo` fail, as a failing pre-commit hook does.
#[cfg(unix)]
fn failing_hook(repo: &TempRepo) {
    use std::os::unix::fs::PermissionsExt;
    let hook = repo.path().join(".git/hooks/pre-commit");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::write(&hook, "#!/bin/sh\necho 'hook says no' >&2\nexit 1\n").unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[test]
fn failed_commit_names_the_branch_and_the_way_back() {
    let repo = team();
    failing_hook(&repo);
    let mut u = unlock_with(&[1]);
    let err = run(&repo, &mut u, |ctx| {
        ops::grant(ctx, "ben", &groups(&["prod"]), false)
    })
    .unwrap_err();
    match &err {
        Error::NotCommitted {
            branch,
            previous,
            files,
            ..
        } => {
            assert_eq!(branch.as_deref(), Some("klavo/grant-ben-prod"));
            assert_eq!(previous.as_deref(), Some("main"));
            assert_eq!(files, &[".sops.yaml".to_string()]);
        }
        other => panic!("expected NotCommitted, got {other:?}"),
    }
    let text = err.to_string();
    for part in [
        "hook says no",
        "`klavo/grant-ben-prod`",
        "git commit -- .sops.yaml",
        "git push -u origin klavo/grant-ben-prod",
        "git checkout main",
        "git branch -D klavo/grant-ben-prod",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert_eq!(current(&repo), "klavo/grant-ben-prod");
}

/// The generated key is in `.sops.yaml` even when committing fails, so
/// it is returned for the one showing, with the failure.
#[cfg(unix)]
#[test]
fn machine_key_survives_a_failed_commit() {
    let repo = team();
    failing_hook(&repo);
    let mut u = unlock_with(&[1]);
    let groups = vec!["prod".to_string()];
    let done = run(&repo, &mut u, |ctx| {
        ops::machine_add(ctx, "ci", &groups, None, false)
    })
    .unwrap();
    let secret = done.generated.as_ref().expect("generated");
    let id: age::x25519::Identity = secret.parse().unwrap();
    assert_eq!(
        klavo_on_disk(&repo).machines[0].age,
        id.to_public().to_string()
    );
    assert!(
        matches!(done.publish_error, Some(Error::NotCommitted { .. })),
        "{done:?}"
    );
    assert!(!format!("{done:?}").contains(secret.as_str()));
}

fn groups(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// [`team`] with a third group, `qa`, holding ana.
fn team_with_qa() -> TempRepo {
    let repo = team();
    let mut u = unlock_with(&[1]);
    run(&repo, &mut u, |ctx| {
        ops::group_add(
            ctx,
            "qa",
            &groups(&["qa/**"]),
            &groups(&["ana"]),
            false,
            true,
        )
    })
    .unwrap();
    repo.git(&["commit", "-qam", "qa"]);
    repo
}

fn commits(repo: &TempRepo) -> usize {
    repo.git(&["rev-list", "--count", "HEAD"])
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn grant_and_revoke_several_groups_in_one_commit() {
    let repo = team_with_qa();
    let mut u = unlock_with(&[1]);
    let before = commits(&repo);
    let done = run(&repo, &mut u, |ctx| {
        ops::grant(ctx, "ben", &groups(&["prod", "qa"]), false)
    })
    .unwrap();
    assert_eq!(
        done.published.branch.as_deref(),
        Some("klavo/grant-ben-prod-qa")
    );
    assert_eq!(done.summary, "added ben to prod, qa");
    assert_eq!(commits(&repo), before + 1);
    assert!(
        repo.git(&["log", "-1", "--format=%s"])
            .contains("Grant ben access to prod, qa")
    );
    let k = klavo_on_disk(&repo);
    for g in ["prod", "qa"] {
        let group = k.groups.iter().find(|x| x.name == g).unwrap();
        assert!(group.members.contains(&"ben".to_string()), "{g}");
    }

    let before = commits(&repo);
    let done = run(&repo, &mut u, |ctx| {
        ops::revoke(ctx, "ben", &groups(&["prod", "qa"]), false)
    })
    .unwrap();
    assert_eq!(
        done.published.branch.as_deref(),
        Some("klavo/revoke-ben-prod-qa")
    );
    assert_eq!(done.summary, "removed ben from prod, qa");
    assert_eq!(commits(&repo), before + 1);
    let k = klavo_on_disk(&repo);
    for g in ["prod", "qa"] {
        let group = k.groups.iter().find(|x| x.name == g).unwrap();
        assert!(!group.members.contains(&"ben".to_string()), "{g}");
    }
}

#[test]
fn several_groups_are_all_checked_before_any_change() {
    let repo = team_with_qa();
    let mut u = unlock_with(&[1]);
    let text = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    let (branch, before) = (current(&repo), commits(&repo));
    let unchanged = |repo: &TempRepo| {
        assert_eq!(
            std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap(),
            text
        );
        assert_eq!(current(repo), branch);
        assert_eq!(commits(repo), before);
    };

    let err = run(&repo, &mut u, |ctx| {
        ops::grant(ctx, "ben", &groups(&["prod", "stagin"]), false)
    })
    .unwrap_err();
    assert!(matches!(err, Error::UnknownGroup { .. }), "{err}");
    unchanged(&repo);

    let err = run(&repo, &mut u, |ctx| {
        ops::grant(ctx, "ben", &groups(&["prod", "staging"]), false)
    })
    .unwrap_err();
    assert!(
        matches!(&err, Error::AlreadyMember { group, .. } if group == "staging"),
        "{err}"
    );
    unchanged(&repo);

    let err = run(&repo, &mut u, |ctx| {
        ops::revoke(ctx, "ben", &groups(&["staging", "prod"]), false)
    })
    .unwrap_err();
    assert!(
        matches!(&err, Error::NotMember { group, .. } if group == "prod"),
        "{err}"
    );
    unchanged(&repo);

    let err = run(&repo, &mut u, |ctx| {
        ops::revoke(ctx, "ana", &groups(&["staging", "prod"]), false)
    })
    .unwrap_err();
    assert!(matches!(err, Error::LastMember { .. }), "{err}");
    unchanged(&repo);
}
