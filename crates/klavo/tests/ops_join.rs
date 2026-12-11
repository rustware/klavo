mod common;

use common::fake_agent::{Calls, FakeAgent, proof, seeded_key};
use common::repo::TempRepo;
use klavo::Error;
use klavo::agent::wire;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::config::{Group, Klavo, Person, SopsYaml};
use klavo::key::{Salt, derive};
use klavo::ops::{self, Ctx};
use klavo::prompt::NoPrompt;
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;
use std::sync::{Arc, Mutex};

const README: &str = "# Secrets

The files in this directory are encrypted with [SOPS](https://github.com/getsops/sops). Who can read them is set in `.sops.yaml` and managed with [Klavo](https://klavo.dev).

- Install Klavo: `npm i -g @klavo/cli` or `cargo install klavo`.
- Get access: run `klavo onboard` and open the pull request it links to. Someone who already has access finishes it with `klavo sync`.
- Run your app with these secrets: `klavo run -- <command>`.
";

type Spy = Arc<Mutex<Calls>>;

fn agent_key(k: &ssh_key::PrivateKey) -> AgentKey {
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: k.comment().into(),
    }
}

fn agent_of(fake: FakeAgent) -> (Agent, Spy) {
    let calls = fake.calls.clone();
    (
        Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(fake)),
        calls,
    )
}

fn agent_with(keys: Vec<ssh_key::PrivateKey>) -> (Agent, Spy) {
    agent_of(FakeAgent::new(keys))
}

fn test_salt() -> Salt {
    Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap()
}

/// `name` with key `seed`, listed with the test salt and a valid proof.
fn person(name: &str, seed: u8) -> Person {
    person_salted(name, seed, &test_salt())
}

/// `name` with key `seed`, listed with `salt`, the age key it gives and a
/// valid proof.
fn person_salted(name: &str, seed: u8, salt: &Salt) -> Person {
    let key = seeded_key(seed);
    let (mut a, _) = agent_with(vec![key.clone()]);
    let derived = derive(&mut a, &agent_key(&key), salt).unwrap();
    Person {
        salt: Some(salt.clone()),
        name: name.into(),
        proof: Some(proof(&key, &derived.recipient, &derived.salt)),
        ssh: derived.ssh,
        age: derived.recipient,
    }
}

fn line(name: &str, seed: u8) -> String {
    let p = person(name, seed);
    format!(
        "{} {} {} {} {}",
        p.name,
        p.ssh,
        p.age,
        p.salt.unwrap(),
        p.proof.unwrap()
    )
}

/// `name` with key `seed`, as Klavo lists them with the salt their entry
/// has on disk, which a new entry gets at random.
fn as_on_disk(repo: &TempRepo, name: &str, seed: u8) -> Person {
    let k = klavo_on_disk(repo);
    let listed = k.people.iter().find(|q| q.name == name).unwrap();
    let salt = listed.salt.clone().expect("a new entry has a salt");
    assert_ne!(salt, test_salt(), "a new entry's salt is random");
    person_salted(name, seed, &salt)
}

/// Writes `k` into the repository's `.sops.yaml` and commits it.
fn commit_klavo(repo: &TempRepo, k: &Klavo, message: &str) {
    let sops =
        SopsYaml::parse(&std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap()).unwrap();
    repo.write(".sops.yaml", &sops.with_klavo(k).unwrap());
    repo.git(&["commit", "-am", message]);
}

/// A repository where ana (key 1) has `default` (secrets/**) and `staging`
/// (staging/**), committed and pushed.
fn team() -> (TempRepo, Klavo) {
    let repo = TempRepo::new();
    let mut k = Klavo::new();
    k.add_person(person("ana", 1)).unwrap();
    for (name, path) in [("default", "secrets/**"), ("staging", "staging/**")] {
        k.add_group(Group {
            name: name.into(),
            paths: vec![path.into()],
            members: vec!["ana".into()],
        })
        .unwrap();
    }
    repo.write(".sops.yaml", &SopsYaml::new_file(&k).unwrap());
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "team"]);
    repo.git(&["push"]);
    (repo, k)
}

fn run<T>(
    repo: &TempRepo,
    unlock: &mut Unlock,
    f: impl FnOnce(&mut Ctx) -> Result<T, Error>,
) -> Result<T, Error> {
    run_key(repo, unlock, None, f)
}

fn run_key<T>(
    repo: &TempRepo,
    unlock: &mut Unlock,
    key: Option<&str>,
    f: impl FnOnce(&mut Ctx) -> Result<T, Error>,
) -> Result<T, Error> {
    let ws = Workspace::find(repo.path()).unwrap();
    let mut prompt = NoPrompt;
    let mut ctx = Ctx {
        ws: &ws,
        unlock,
        prompt: &mut prompt,
        key,
        now: time::OffsetDateTime::UNIX_EPOCH,
        sops: &mut klavo::sops::LazySops::ready(common::sops()),
    };
    f(&mut ctx)
}

fn unlock_with(seeds: &[u8]) -> (Unlock, Spy) {
    let (a, calls) = agent_with(seeds.iter().map(|s| seeded_key(*s)).collect());
    (Unlock::new(vec![a], vec![], vec![], false), calls)
}

fn klavo_on_disk(repo: &TempRepo) -> Klavo {
    let text = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    SopsYaml::parse(&text).unwrap().klavo().unwrap().clone()
}

fn branches(repo: &TempRepo) -> Vec<String> {
    repo.git(&["branch", "--list", "klavo/*", "--format=%(refname:short)"])
        .lines()
        .map(String::from)
        .collect()
}

fn current(repo: &TempRepo) -> String {
    repo.git(&["branch", "--show-current"]).trim().into()
}

#[test]
fn init_new_repo() {
    let repo = TempRepo::new();
    let (mut u, calls) = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| ops::init(ctx, Some("ana"), false)).unwrap();

    let mut expected = Klavo::new();
    expected.add_person(as_on_disk(&repo, "ana", 1)).unwrap();
    expected
        .add_group(Group {
            name: "default".into(),
            paths: vec!["secrets/**".into()],
            members: vec!["ana".into()],
        })
        .unwrap();
    let sops = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    assert_eq!(sops, SopsYaml::new_file(&expected).unwrap());

    let readme = std::fs::read_to_string(repo.path().join("secrets/README.md")).unwrap();
    assert_eq!(readme, README);
    // Two to derive (checked), one to sign the entry.
    assert_eq!(calls.lock().unwrap().sign, 3);
    assert_eq!(done.published.branch.as_deref(), Some("klavo/init"));
    assert!(done.published.pushed);
    assert_eq!(current(&repo), "klavo/init");
    assert!(
        repo.origin_git(&["branch", "--list", "klavo/init"])
            .contains("klavo/init")
    );
}

#[test]
fn init_adopts_existing() {
    let repo = TempRepo::new();
    let before = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/sops_yaml/write/adopt.before.yaml"),
    )
    .unwrap();
    repo.write(".sops.yaml", &before);
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "sops"]);
    let (mut u, _) = unlock_with(&[1]);
    run(&repo, &mut u, |ctx| ops::init(ctx, Some("ana"), false)).unwrap();

    let after = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    // Klavo's section goes in front; everything else is untouched.
    assert!(after.ends_with(&before), "{after}");
    let k = klavo_on_disk(&repo);
    assert_eq!(k.people, vec![as_on_disk(&repo, "ana", 1)]);
    assert!(k.groups.is_empty());
    assert!(!repo.path().join("secrets/README.md").exists());
}

#[test]
fn init_twice_refused() {
    let (repo, _) = team();
    let (mut u, calls) = unlock_with(&[1]);
    let err = run(&repo, &mut u, |ctx| ops::init(ctx, None, false)).unwrap_err();
    assert!(matches!(err, Error::AlreadyInitialized), "{err}");
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn onboard_adds_and_grants() {
    let (repo, _) = team();
    let (mut u, calls) = unlock_with(&[2]);
    let groups = vec!["staging".to_string()];
    let done = run(&repo, &mut u, |ctx| {
        ops::onboard(ctx, &groups, Some("ben"), false, false)
    })
    .unwrap();
    let k = klavo_on_disk(&repo);
    assert!(k.people.contains(&as_on_disk(&repo, "ben", 2)));
    let staging = k.groups.iter().find(|g| g.name == "staging").unwrap();
    assert_eq!(staging.members, ["ana", "ben"]);
    assert_eq!(
        done.changed.published.branch.as_deref(),
        Some("klavo/onboard-ben")
    );
    assert_eq!(calls.lock().unwrap().sign, 3);
}

#[test]
fn onboard_replaces_keys() {
    let (repo, mut k) = team();
    k.add_person(person("ben", 9)).unwrap();
    k.grant("ben", "staging").unwrap();
    let sops =
        SopsYaml::parse(&std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap()).unwrap();
    repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
    repo.git(&["commit", "-am", "ben"]);

    let (mut u, _) = unlock_with(&[2]);
    let done = run(&repo, &mut u, |ctx| {
        ops::onboard(ctx, &[], Some("ben"), false, false)
    })
    .unwrap();
    assert_eq!(done.changed.summary, "replaced ben's keys");
    let k = klavo_on_disk(&repo);
    let ben = k.people.iter().find(|p| p.name == "ben").unwrap();
    assert_eq!(ben, &as_on_disk(&repo, "ben", 2));
    // A replaced key gets a salt of its own.
    assert_ne!(ben.salt, person("ben", 9).salt);
    let staging = k.groups.iter().find(|g| g.name == "staging").unwrap();
    assert!(staging.members.contains(&"ben".to_string()));
}

#[test]
fn onboard_with_nothing_new_is_refused() {
    let (repo, _) = team();
    let (mut u, _) = unlock_with(&[1]);
    let err = run(&repo, &mut u, |ctx| {
        ops::onboard(ctx, &[], None, false, false)
    })
    .unwrap_err();
    assert!(matches!(err, Error::NothingToDo { .. }), "{err}");
    assert!(branches(&repo).is_empty());
}

#[test]
fn whoami_round_trips() {
    let (repo, _) = team();
    let (mut u, calls) = unlock_with(&[1]);
    let me = run(&repo, &mut u, |ctx| ops::whoami(ctx, None)).unwrap();
    assert_eq!(me.name, "ana");
    assert_eq!(me.proof, person("ana", 1).proof.unwrap());
    // Ana is listed and proven, so her listed salt is kept.
    assert_eq!(me.salt, person("ana", 1).salt.unwrap());
    assert_eq!(ops::parse_whoami(&me.to_string()).unwrap(), me);
    // One to derive, one to sign the line.
    assert_eq!(calls.lock().unwrap().sign, 2);
}

#[test]
fn parse_whoami_is_strict() {
    let good = line("ben", 2);
    assert!(ops::parse_whoami(&format!("  {}  \t", good.replace(' ', "   "))).is_ok());
    let ben = person("ben", 2);
    let without_proof = format!("ben {} {}", ben.ssh, ben.age);
    for bad in [
        "".to_string(),
        "ben".to_string(),
        without_proof,
        format!("{good} extra"),
        good.replace("ssh-ed25519", "ssh-rsa"),
        good.replacen("ben", "Ben", 1),
        good.replace("age1", "age2"),
        good.replace(&ben.proof.clone().unwrap(), "U1NIU0lH"),
    ] {
        assert!(ops::parse_whoami(&bad).is_err(), "{bad}");
    }
}

#[test]
fn add_refuses_duplicates() {
    let (repo, _) = team();
    let (mut u, calls) = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| {
        ops::add(ctx, &line("ben", 2), &["staging".to_string()], false)
    })
    .unwrap();
    assert_eq!(done.published.branch.as_deref(), Some("klavo/add-ben"));
    assert_eq!(calls.lock().unwrap().sign, 0);

    repo.git(&["checkout", "main"]);
    let before = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    let err = run(&repo, &mut u, |ctx| {
        ops::add(ctx, &line("ana", 1), &[], false)
    })
    .unwrap_err();
    assert!(matches!(err, Error::DuplicateName { .. }), "{err}");
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap(),
        before
    );
}

#[test]
fn dirty_sops_yaml_refused() {
    let (repo, _) = team();
    let text = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    repo.write(".sops.yaml", &format!("{text}# local edit\n"));
    let (mut u, _) = unlock_with(&[1]);
    let err = run(&repo, &mut u, |ctx| {
        ops::add(ctx, &line("ben", 2), &[], false)
    })
    .unwrap_err();
    assert!(matches!(err, Error::Dirty { .. }), "{err}");
    assert!(branches(&repo).is_empty());
}

#[test]
fn no_commit_leaves_changes() {
    let (repo, _) = team();
    let (mut u, _) = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| {
        ops::add(ctx, &line("ben", 2), &[], true)
    })
    .unwrap();
    assert_eq!(done.published.branch, None);
    assert!(klavo_on_disk(&repo).people.iter().any(|p| p.name == "ben"));
    assert_eq!(current(&repo), "main");
    assert!(branches(&repo).is_empty());
    assert_eq!(repo.git(&["rev-list", "--count", "HEAD"]).trim(), "2");
    assert!(repo.git(&["status", "--porcelain"]).contains(".sops.yaml"));
}

#[test]
fn key_list_names_owners() {
    let (repo, _) = team();
    let (a, a_calls) = agent_with(vec![seeded_key(1)]);
    let (b, b_calls) = agent_with(vec![seeded_key(2)]);
    // An agent that also holds a key of another type.
    let mut rsa_blob = Vec::new();
    wire::put_string(&mut rsa_blob, b"ssh-rsa");
    let mut answer = vec![wire::IDENTITIES_ANSWER];
    wire::put_u32(&mut answer, 1);
    wire::put_string(&mut answer, &rsa_blob);
    wire::put_string(&mut answer, b"old-rsa");
    let (c, _) = agent_of(FakeAgent::new(vec![]).reply_with(answer));
    let mut u = Unlock::new(vec![a, b, c], vec![], vec![], false);

    let list = run(&repo, &mut u, ops::key_list).unwrap();
    let owners: Vec<Vec<Option<String>>> = list
        .agents
        .iter()
        .map(|a| a.keys.iter().map(|(_, o)| o.clone()).collect())
        .collect();
    assert_eq!(
        owners,
        [vec![Some("ana".to_string())], vec![None], vec![None]]
    );
    for calls in [a_calls, b_calls] {
        assert_eq!(calls.lock().unwrap().sign, 0);
    }
}

#[test]
fn key_list_works_without_sops_yaml() {
    let repo = TempRepo::new();
    let (mut u, _) = unlock_with(&[1]);
    let list = run(&repo, &mut u, ops::key_list).unwrap();
    assert_eq!(list.agents[0].keys[0].1, None);
}

#[test]
fn key_check_and_show() {
    let (repo, _) = team();
    let (mut u, calls) = unlock_with(&[1]);
    run(&repo, &mut u, ops::key_check).unwrap();
    assert_eq!(calls.lock().unwrap().sign, 2);

    let (mut u, calls) = unlock_with(&[1]);
    let age = run(&repo, &mut u, ops::key_show).unwrap();
    assert_eq!(calls.lock().unwrap().sign, 1);
    assert_eq!(age, person("ana", 1).age);

    let (a, _) = agent_of(FakeAgent::new(vec![seeded_key(1)]).nondeterministic());
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let err = run(&repo, &mut u, ops::key_check).unwrap_err();
    assert!(matches!(err, Error::NotDeterministic { .. }), "{err}");
}

#[test]
fn whoami_uses_the_given_name() {
    let (repo, _) = team();
    let (mut u, _) = unlock_with(&[2]);
    let me = run(&repo, &mut u, |ctx| ops::whoami(ctx, Some("ben"))).unwrap();
    assert_eq!(me.name, "ben");
    assert_eq!(me.age, person_salted("ben", 2, &me.salt).age);
    let (mut u, _) = unlock_with(&[2]);
    let err = run(&repo, &mut u, |ctx| ops::whoami(ctx, Some("Ben B"))).unwrap_err();
    assert!(matches!(err, Error::BadName { .. }), "{err}");
}

#[test]
fn ctx_key_picks_among_unlisted_keys() {
    let repo = TempRepo::new();
    let want = agent_key(&seeded_key(2)).fingerprint();
    let (mut u, calls) = unlock_with(&[1, 2]);
    let err = run(&repo, &mut u, |ctx| ops::whoami(ctx, Some("ben"))).unwrap_err();
    assert!(matches!(err, Error::NeedsFlag { .. }), "{err}");
    let me = run_key(&repo, &mut u, Some(&want), |ctx| {
        ops::whoami(ctx, Some("ben"))
    })
    .unwrap();
    assert_eq!(me.ssh, person("ben", 2).ssh);
    assert_eq!(me.age, person_salted("ben", 2, &me.salt).age);
    // One to derive, one to sign the line.
    assert_eq!(calls.lock().unwrap().sign, 2);
}

#[test]
fn whoami_then_add_round_trips_with_the_proof() {
    let (repo, _) = team();
    let (mut bens, _) = unlock_with(&[2]);
    let me = run(&repo, &mut bens, |ctx| ops::whoami(ctx, Some("ben"))).unwrap();
    let line = me.to_string();
    assert_eq!(line.lines().count(), 1, "{line}");
    assert_eq!(line.split_whitespace().count(), 6, "{line}");

    let (mut anas, _) = unlock_with(&[1]);
    run(&repo, &mut anas, |ctx| {
        ops::add(ctx, &line, &["staging".to_string()], false)
    })
    .unwrap();
    let k = klavo_on_disk(&repo);
    let ben = k.people.iter().find(|p| p.name == "ben").unwrap();
    assert_eq!(ben.salt.as_ref(), Some(&me.salt));
    assert_eq!(ben, &person_salted("ben", 2, &me.salt));
    assert_eq!(ben.proof.as_deref(), Some(me.proof.as_str()));
    assert!(k.unproven().is_empty(), "{:?}", k.unproven());
}

#[test]
fn tampered_whoami_line_is_refused_by_add() {
    let (repo, _) = team();
    let ben = person("ben", 2);
    let other_age = person("x", 3).age;
    let proof = ben.proof.clone().unwrap();
    let salt = ben.salt.clone().unwrap();
    // The last character of the base64 changes a signature byte.
    let flipped = {
        let mut p = proof.clone();
        let last = p.pop().unwrap();
        p.push(if last == 'A' { 'B' } else { 'A' });
        p
    };
    for tampered in [
        // Another age key, with ben's SSH key and proof.
        format!("ben {} {other_age} {salt} {proof}", ben.ssh),
        // Someone else's SSH key, with ben's age key and proof.
        format!("ben {} {} {salt} {proof}", person("x", 3).ssh, ben.age),
        format!("ben {} {} {salt} {flipped}", ben.ssh, ben.age),
        format!("ben {} {} {salt} not-base64!", ben.ssh, ben.age),
        // Another salt, with ben's keys and proof.
        format!("ben {} {} {} {proof}", ben.ssh, ben.age, Salt::generate()),
    ] {
        let (mut u, _) = unlock_with(&[1]);
        let err = run(&repo, &mut u, |ctx| ops::add(ctx, &tampered, &[], false)).unwrap_err();
        match &err {
            Error::BadWhoami { reason } => assert!(
                reason.contains(
                    "its proof isn't the SSH key's signature of the age key and salt, so the line was changed or cut short"
                ),
                "{reason}"
            ),
            other => panic!("expected BadWhoami, got {other:?}"),
        }
        assert!(err.to_string().contains("klavo whoami"), "{err}");
        assert!(branches(&repo).is_empty());
        assert!(!klavo_on_disk(&repo).people.iter().any(|p| p.name == "ben"));
    }
}

/// An entry with your SSH key whose salt and age key Klavo didn't pick for
/// you (no proof binds them) is never adopted: onboarding lists a new salt
/// and age key, with a proof.
#[test]
fn onboard_never_adopts_a_salt_it_did_not_pick() {
    let (repo, mut k) = team();
    k.people[0].proof = None;
    commit_klavo(&repo, &k, "ana without a proof");
    assert_eq!(klavo_on_disk(&repo).unproven(), ["ana"]);

    let (mut u, calls) = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| {
        ops::onboard(ctx, &[], None, false, false)
    })
    .unwrap();
    assert_eq!(done.changed.summary, "listed a new age key for ana");
    // One with the listed salt (it gives the listed age key: the proof is
    // all that was missing), two to derive a new key (checked), one to
    // sign the entry.
    assert_eq!(calls.lock().unwrap().sign, 4);
    let k = klavo_on_disk(&repo);
    let ana = &k.people[0];
    assert_ne!(ana.salt, Some(test_salt()));
    assert_ne!(ana.age, person("ana", 1).age);
    assert!(ana.proven(), "{ana:?}");
    assert_eq!(ana, &as_on_disk(&repo, "ana", 1));
    assert!(k.unproven().is_empty());

    // Valid now, so there is nothing to do again.
    let (mut u, _) = unlock_with(&[1]);
    let err = run(&repo, &mut u, |ctx| {
        ops::onboard(ctx, &[], None, false, false)
    })
    .unwrap_err();
    assert!(matches!(err, Error::NothingToDo { .. }), "{err}");
}

/// The proof covers the salt: an entry whose salt was edited isn't valid,
/// so onboarding lists a new salt and age key instead of keeping it.
#[test]
fn onboard_replaces_an_entry_whose_salt_was_edited() {
    let (repo, mut k) = team();
    let edited = Salt::generate();
    k.people[0].salt = Some(edited.clone());
    commit_klavo(&repo, &k, "ana's salt edited");
    assert_eq!(klavo_on_disk(&repo).unproven(), ["ana"]);

    let (mut u, calls) = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| {
        ops::onboard(ctx, &[], None, false, false)
    })
    .unwrap();
    assert_eq!(done.changed.summary, "listed a new age key for ana");
    // One with the edited salt (it gives another key), two with a new one
    // (checked), one to sign the entry.
    assert_eq!(calls.lock().unwrap().sign, 4);
    let ana = klavo_on_disk(&repo).people[0].clone();
    assert_ne!(ana.salt, Some(edited.clone()));
    assert_ne!(ana.salt, Some(test_salt()));
    assert_ne!(ana.age, person("ana", 1).age);
    assert_ne!(ana.age, person_salted("ana", 1, &edited).age);
    assert!(ana.proven(), "{ana:?}");
    assert_eq!(ana, as_on_disk(&repo, "ana", 1));
}

#[test]
fn onboard_keeps_a_valid_entry() {
    let (repo, mut k) = team();
    k.add_machine(klavo::config::Machine {
        name: "ci".into(),
        age: person("ci", 7).age,
    })
    .unwrap();
    k.add_group(Group {
        name: "ops".into(),
        paths: vec!["ops/**".into()],
        members: vec!["ci".into()],
    })
    .unwrap();
    commit_klavo(&repo, &k, "ops");

    let (mut u, calls) = unlock_with(&[1]);
    let groups = vec!["ops".to_string()];
    let done = run(&repo, &mut u, |ctx| {
        ops::onboard(ctx, &groups, None, false, false)
    })
    .unwrap();
    assert_eq!(done.changed.summary, "ana was already listed in ops");
    // Two to derive (checked); the entry isn't signed again.
    assert_eq!(calls.lock().unwrap().sign, 2);
    let k = klavo_on_disk(&repo);
    assert_eq!(k.people, vec![person("ana", 1)]);
    let ops_group = k.groups.iter().find(|g| g.name == "ops").unwrap();
    assert_eq!(ops_group.members, ["ci", "ana"]);
}

#[test]
fn onboard_new_key_rotates() {
    let (repo, _) = team();
    let (mut u, calls) = unlock_with(&[1]);
    let done = run(&repo, &mut u, |ctx| {
        ops::onboard(ctx, &[], None, false, true)
    })
    .unwrap();
    assert_eq!(done.changed.summary, "listed a new age key for ana");
    // One with the listed salt, two with the new one, one for the proof.
    assert_eq!(calls.lock().unwrap().sign, 4);
    let ana = klavo_on_disk(&repo).people[0].clone();
    assert_ne!(ana.salt, Some(test_salt()));
    assert_ne!(ana.age, person("ana", 1).age);
    assert!(ana.proven(), "{ana:?}");
    assert_eq!(ana, as_on_disk(&repo, "ana", 1));
}

#[test]
fn unlisted_whoami_gives_a_new_salt_each_time() {
    let (repo, _) = team();
    let (mut u, _) = unlock_with(&[2]);
    let one = run(&repo, &mut u, |ctx| ops::whoami(ctx, Some("ben"))).unwrap();
    let two = run(&repo, &mut u, |ctx| ops::whoami(ctx, Some("ben"))).unwrap();
    assert_ne!(one.salt, two.salt);
    assert_ne!(one.age, two.age);
    assert_eq!(one.age, person_salted("ben", 2, &one.salt).age);
    assert_eq!(two.age, person_salted("ben", 2, &two.salt).age);

    let (mut anas, _) = unlock_with(&[1]);
    run(&repo, &mut anas, |ctx| {
        ops::add(ctx, &one.to_string(), &[], false)
    })
    .unwrap();
    let k = klavo_on_disk(&repo);
    let ben = k.people.iter().find(|p| p.name == "ben").unwrap();
    assert_eq!(ben, &person_salted("ben", 2, &one.salt));
    assert!(ben.proven());
}

#[test]
fn key_show_needs_your_entry() {
    let (repo, _) = team();
    let (mut u, calls) = unlock_with(&[2]);
    let err = run(&repo, &mut u, ops::key_show).unwrap_err();
    assert!(matches!(err, Error::NotListedHere), "{err}");
    assert_eq!(calls.lock().unwrap().sign, 0);

    let (mut u, _) = unlock_with(&[1]);
    let age = run(&repo, &mut u, ops::key_show).unwrap();
    assert_eq!(age, person("ana", 1).age);
}

#[test]
fn key_show_without_a_salt_needs_onboard() {
    let (repo, mut k) = team();
    k.people[0].salt = None;
    commit_klavo(&repo, &k, "ana without a salt");
    let (mut u, calls) = unlock_with(&[1]);
    let err = run(&repo, &mut u, ops::key_show).unwrap_err();
    assert!(
        matches!(&err, Error::NoSalt { name } if name == "ana"),
        "{err}"
    );
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn key_check_works_unlisted() {
    let (repo, _) = team();
    let (mut u, calls) = unlock_with(&[2]);
    run(&repo, &mut u, ops::key_check).unwrap();
    assert_eq!(calls.lock().unwrap().sign, 2);
}

#[test]
fn init_lists_the_salt_it_derived_with() {
    let repo = TempRepo::new();
    let (mut u, calls) = unlock_with(&[1]);
    run(&repo, &mut u, |ctx| ops::init(ctx, Some("ana"), false)).unwrap();
    let ana = klavo_on_disk(&repo).people[0].clone();
    assert!(ana.proven(), "{ana:?}");
    assert_eq!(ana, as_on_disk(&repo, "ana", 1));
    assert_eq!(calls.lock().unwrap().sign, 3);
}

#[test]
fn whoami_line_has_six_parts() {
    let ben = person("ben", 2);
    let parsed = ops::parse_whoami(&line("ben", 2)).unwrap();
    assert_eq!(parsed.salt.as_str(), "AAECAwQFBgcICQoLDA0ODw");
    let five = format!("ben {} {} {}", ben.ssh, ben.age, ben.proof.unwrap());
    match ops::parse_whoami(&five).unwrap_err() {
        Error::BadWhoami { reason } => assert!(reason.contains("six parts"), "{reason}"),
        other => panic!("expected BadWhoami, got {other:?}"),
    }
}

#[test]
fn add_refuses_a_malformed_salt() {
    let (repo, _) = team();
    let ben = person("ben", 2);
    let bad = format!("ben {} {} abc {}", ben.ssh, ben.age, ben.proof.unwrap());
    let (mut u, _) = unlock_with(&[1]);
    let err = run(&repo, &mut u, |ctx| ops::add(ctx, &bad, &[], false)).unwrap_err();
    match &err {
        Error::BadWhoami { reason } => {
            assert!(
                reason.contains("the fifth part should be a salt"),
                "{reason}"
            )
        }
        other => panic!("expected BadWhoami, got {other:?}"),
    }
    assert!(!klavo_on_disk(&repo).people.iter().any(|p| p.name == "ben"));
}

#[test]
fn add_stores_the_salt() {
    let (repo, _) = team();
    let (mut u, _) = unlock_with(&[1]);
    run(&repo, &mut u, |ctx| {
        ops::add(ctx, &line("ben", 2), &[], false)
    })
    .unwrap();
    let k = klavo_on_disk(&repo);
    let ben = k.people.iter().find(|p| p.name == "ben").unwrap();
    assert_eq!(ben.salt, person("ben", 2).salt);
    assert!(ben.proven());
}

#[test]
fn init_and_onboard_write_a_salt() {
    let repo = TempRepo::new();
    let (mut u, _) = unlock_with(&[1]);
    run(&repo, &mut u, |ctx| ops::init(ctx, Some("ana"), false)).unwrap();
    let k = klavo_on_disk(&repo);
    let salt = k.people[0].salt.clone().unwrap();
    assert_eq!(klavo::key::Salt::parse(salt.as_str()), Some(salt));

    let (repo, _) = team();
    let (mut u, _) = unlock_with(&[2]);
    run(&repo, &mut u, |ctx| {
        ops::onboard(ctx, &[], Some("ben"), false, false)
    })
    .unwrap();
    let k = klavo_on_disk(&repo);
    let ben = k.people.iter().find(|p| p.name == "ben").unwrap();
    let salt = ben.salt.clone().unwrap();
    assert_eq!(klavo::key::Salt::parse(salt.as_str()), Some(salt));
    // Ana's entry is untouched.
    assert_eq!(k.people[0], person("ana", 1));
}

/// A valid entry always gives the age key it lists, unless something other
/// than Klavo made its proof: onboarding then changes nothing and says to
/// pick a new key.
#[test]
fn onboard_refuses_a_proven_entry_that_gives_another_key() {
    let (repo, mut k) = team();
    let other = person("x", 3).age;
    k.people[0].age = other.clone();
    k.people[0].proof = Some(proof(&seeded_key(1), &other, &test_salt()));
    commit_klavo(&repo, &k, "ana with an age key her salt doesn't give");
    assert!(klavo_on_disk(&repo).people[0].proven());
    let before = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();

    let (mut u, calls) = unlock_with(&[1]);
    let err = run(&repo, &mut u, |ctx| {
        ops::onboard(ctx, &[], None, false, false)
    })
    .unwrap_err();
    assert!(
        matches!(&err, Error::ProvenKeyMismatch { name } if name == "ana"),
        "{err}"
    );
    assert!(err.to_string().contains("klavo onboard --new-key"), "{err}");
    // Two to derive (checked); nothing is signed.
    assert_eq!(calls.lock().unwrap().sign, 2);
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap(),
        before
    );
    assert!(branches(&repo).is_empty());
}
