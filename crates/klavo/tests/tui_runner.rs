mod common;

use age::x25519::Identity;
use common::fake_agent::{FakeAgent, proof, seeded_key};
use common::repo::TempRepo;
use common::secrets::decrypt;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::cli::tui::app::Request;
use klavo::cli::tui::runner::{invocation_line, perform};
use klavo::config::{Group, Klavo, Person, SopsYaml};
use klavo::key::{Salt, derive};
use klavo::ops::Ctx;
use klavo::prompt::NoPrompt;
use klavo::sops::LazySops;
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;
use zeroize::Zeroizing;

fn agent_key(k: &ssh_key::PrivateKey) -> AgentKey {
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: k.comment().into(),
    }
}

fn person(name: &str, seed: u8) -> (Person, Identity) {
    let key = seeded_key(seed);
    let mut agent = Agent::new(
        AgentKind::EnvSocket,
        "test".into(),
        Box::new(FakeAgent::new(vec![key.clone()])),
    );
    let salt = Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap();
    let derived = derive(&mut agent, &agent_key(&key), &salt).unwrap();
    (
        Person {
            salt: Some(salt),
            name: name.into(),
            proof: Some(proof(&key, &derived.recipient, &derived.salt)),
            ssh: derived.ssh,
            age: derived.recipient,
        },
        derived.identity,
    )
}

/// ana (key 1) is in `staging` and `production`; bob is in `staging` only.
fn team() -> (TempRepo, Identity) {
    let repo = TempRepo::new();
    let (ana, ana_id) = person("ana", 1);
    let (bob, _) = person("bob", 2);
    let mut k = Klavo::new();
    k.add_person(ana).unwrap();
    k.add_person(bob).unwrap();
    for (name, path, members) in [
        ("staging", "secrets/**", vec!["ana", "bob"]),
        ("production", "production/**", vec!["ana"]),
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
    (repo, ana_id)
}

fn members_of(repo: &TempRepo, group: &str) -> Vec<String> {
    let text = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    let klavo = SopsYaml::parse(&text).unwrap().klavo().unwrap().clone();
    klavo
        .groups
        .iter()
        .find(|g| g.name == group)
        .unwrap()
        .members
        .clone()
}

/// Performs `request` in `repo`, returning the exit codes and how often it paused.
fn perform_in(repo: &TempRepo, request: Request) -> (Vec<i32>, usize) {
    let ws = Workspace::find(repo.path()).unwrap();
    let agent = Agent::new(
        AgentKind::EnvSocket,
        "test".into(),
        Box::new(FakeAgent::new(vec![seeded_key(1)])),
    );
    let mut unlock = Unlock::new(vec![agent], vec![], vec![], false);
    let mut prompt = NoPrompt;
    let mut sops = LazySops::ready(common::sops());
    let mut ctx = Ctx {
        ws: &ws,
        unlock: &mut unlock,
        prompt: &mut prompt,
        key: None,
        now: time::OffsetDateTime::UNIX_EPOCH,
        sops: &mut sops,
    };
    let mut pauses = 0;
    let codes = perform(&mut ctx, request, &ws.config_dir, &mut || pauses += 1);
    (codes, pauses)
}

fn list(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

#[test]
fn grant_runs_like_the_command() {
    let (repo, _) = team();
    let request = Request::Commands(vec![list(&[
        "grant",
        "--no-commit",
        "--",
        "bob",
        "production",
    ])]);
    let (codes, pauses) = perform_in(&repo, request);
    assert_eq!(codes, vec![0]);
    assert!(members_of(&repo, "production").contains(&"bob".to_string()));
    assert_eq!(pauses, 1);
}

#[test]
fn a_failing_command_stops_the_rest_and_still_pauses() {
    let (repo, _) = team();
    let request = Request::Commands(vec![
        list(&["grant", "--no-commit", "--", "nobody", "production"]),
        list(&["grant", "--no-commit", "--", "bob", "production"]),
    ]);
    let (codes, pauses) = perform_in(&repo, request);
    assert_eq!(codes, vec![1]);
    assert!(!members_of(&repo, "production").contains(&"bob".to_string()));
    assert_eq!(pauses, 1);
}

#[test]
fn a_command_that_does_not_parse_counts_as_two() {
    let (repo, _) = team();
    let request = Request::Commands(vec![list(&["no-such-command"])]);
    let (codes, pauses) = perform_in(&repo, request);
    assert_eq!(codes, vec![2]);
    assert_eq!(pauses, 1);
}

#[test]
fn set_uses_the_typed_value() {
    let (repo, ana_id) = team();
    let request = Request::Set {
        path: "secrets/a.yaml".into(),
        name: "API_TOKEN".into(),
        value: Zeroizing::new("s3cr".into()),
    };
    let (codes, pauses) = perform_in(&repo, request);
    assert_eq!(codes, vec![0]);
    assert_eq!(pauses, 1);
    let plain = decrypt(&repo.path().join("secrets/a.yaml"), &ana_id);
    assert!(plain.contains("API_TOKEN: s3cr"), "{plain}");
}

#[test]
fn quit_and_reload_run_nothing() {
    let (repo, _) = team();
    for request in [Request::Quit, Request::Reload] {
        let (codes, pauses) = perform_in(&repo, request);
        assert_eq!(codes, Vec::<i32>::new());
        assert_eq!(pauses, 0);
    }
}

#[test]
fn invocation_line_quotes_and_cleans() {
    assert_eq!(
        invocation_line(&list(&["edit", "--", "odd name.yaml"])),
        "klavo edit -- 'odd name.yaml'"
    );
    let line = invocation_line(&list(&["edit", "--", "a\x1bb"]));
    assert!(!line.contains('\x1b'), "{line:?}");
}
