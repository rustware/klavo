mod common;

use common::repo::TempRepo;
use common::secrets::{
    Team, encrypt, encrypt_for_keys, encrypt_with_kms, encrypt_yaml, sops_binary, sops_ini,
    sops_yaml, team,
};
use klavo::config::{CreationRule, SopsYaml};
use klavo::files::{FileState, SecretFile, effective_rules, scan};
use klavo::workspace::Workspace;
use klavo_sops::{Format, Rules};

fn scan_repo(repo: &TempRepo) -> Vec<SecretFile> {
    let ws = Workspace::find(repo.path()).unwrap();
    let cfg = ws.load().unwrap().unwrap();
    scan(&ws, &cfg).unwrap()
}

fn state_of<'a>(files: &'a [SecretFile], path: &str) -> &'a FileState {
    &files
        .iter()
        .find(|f| f.path == path)
        .unwrap_or_else(|| panic!("{path} isn't listed: {files:?}"))
        .state
}

fn repo_with_config() -> (TempRepo, Team) {
    let repo = TempRepo::new();
    let t = team();
    repo.write(".sops.yaml", &sops_yaml(&t.klavo, &["^legacy/"]));
    (repo, t)
}

#[test]
fn states_by_recipients() {
    let (repo, t) = repo_with_config();
    repo.write(
        "secrets/staging/ok.yaml",
        &encrypt_yaml("a: 1\n", &[&t.ana, &t.ci]),
    );
    repo.write(
        "secrets/staging/short.yaml",
        &encrypt_yaml("a: 1\n", &[&t.ana]),
    );
    repo.write(
        "secrets/staging/extra.yaml",
        &encrypt_yaml("a: 1\n", &[&t.ana, &t.ci, &t.stranger]),
    );
    let token_rules = Rules {
        unencrypted_suffix: Some("_TOKEN".into()),
        ..Rules::default()
    };
    repo.write(
        "secrets/staging/rules.yaml",
        &encrypt(Format::Yaml, "a: 1\n", &token_rules, &[&t.ana, &t.ci]),
    );

    let files = scan_repo(&repo);
    assert_eq!(
        state_of(&files, "secrets/staging/ok.yaml"),
        &FileState::UpToDate
    );
    assert_eq!(
        state_of(&files, "secrets/staging/short.yaml"),
        &FileState::NeedsSync {
            rules_differ: false
        }
    );
    assert_eq!(
        state_of(&files, "secrets/staging/extra.yaml"),
        &FileState::UnknownRecipients {
            keys: vec![Team::pub_of(&t.stranger)]
        }
    );
    assert_eq!(
        state_of(&files, "secrets/staging/rules.yaml"),
        &FileState::NeedsSync { rules_differ: true }
    );
    let ok = files
        .iter()
        .find(|f| f.path == "secrets/staging/ok.yaml")
        .unwrap();
    assert_eq!(ok.group.as_deref(), Some("staging"));
    assert_eq!(ok.format, Some(Format::Yaml));
    assert_eq!(ok.recipients.len(), 2);
}

#[test]
fn unmanaged_and_ungrouped() {
    let (repo, t) = repo_with_config();
    repo.write("legacy/a.yaml", &encrypt_yaml("a: 1\n", &[&t.ana]));
    repo.write("other/b.yaml", &encrypt_yaml("a: 1\n", &[&t.ana]));
    let files = scan_repo(&repo);
    assert_eq!(state_of(&files, "legacy/a.yaml"), &FileState::NotManaged);
    assert_eq!(state_of(&files, "other/b.yaml"), &FileState::NoGroup);
    assert!(!state_of(&files, "other/b.yaml").needs_attention());
    assert!(!state_of(&files, "legacy/a.yaml").needs_attention());
}

#[test]
fn plaintext_and_broken_files_flagged() {
    let (repo, _t) = repo_with_config();
    repo.write("secrets/staging/plain.yaml", "a: 1\n");
    repo.write(
        "secrets/staging/conflict.yaml",
        "<<<<<<< HEAD\na: 1\n=======\na: 2\n>>>>>>> branch\n",
    );
    repo.write("secrets/README.md", "# notes\n");
    repo.write("secrets/staging/notes.txt", "hello\n");
    // Outside every group, a file that doesn't parse or isn't encrypted is not listed.
    repo.write("config/tsconfig.json", "{ // comment\n \"a\": 1 }\n");
    repo.write("config/plain.yaml", "a: 1\n");

    let files = scan_repo(&repo);
    assert_eq!(
        state_of(&files, "secrets/staging/plain.yaml"),
        &FileState::Plaintext
    );
    let FileState::Unreadable { reason } = state_of(&files, "secrets/staging/conflict.yaml") else {
        panic!("expected Unreadable: {files:?}");
    };
    assert!(!reason.contains("HEAD"), "{reason}");
    assert!(reason.chars().count() <= 200);
    for path in [
        "secrets/staging/plain.yaml",
        "secrets/staging/conflict.yaml",
    ] {
        assert!(state_of(&files, path).needs_attention(), "{path}");
    }
    let listed: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    for hidden in [
        "secrets/README.md",
        "secrets/staging/notes.txt",
        "config/tsconfig.json",
        "config/plain.yaml",
        ".sops.yaml",
        "README.md",
    ] {
        assert!(!listed.contains(&hidden), "{hidden} is listed: {listed:?}");
    }
}

#[test]
fn non_age_files() {
    let (repo, t) = repo_with_config();
    repo.write(
        "secrets/staging/kms.yaml",
        &encrypt_with_kms("a: 1\n", &[&t.ana, &t.ci]),
    );
    repo.write("other/kms.yaml", &encrypt_with_kms("a: 1\n", &[&t.ana]));
    let files = scan_repo(&repo);
    assert_eq!(
        state_of(&files, "secrets/staging/kms.yaml"),
        &FileState::NonAge
    );
    assert_eq!(state_of(&files, "other/kms.yaml"), &FileState::NonAge);
    assert!(!FileState::NonAge.needs_attention());
    // In a group's paths, it needs a person's attention; outside, it doesn't.
    let file = |p: &str| files.iter().find(|f| f.path == p).unwrap();
    assert_eq!(
        file("secrets/staging/kms.yaml").group.as_deref(),
        Some("staging")
    );
    assert!(file("secrets/staging/kms.yaml").needs_attention());
    assert!(!file("other/kms.yaml").needs_attention());
}

#[test]
fn former_members_are_not_unknown() {
    let (repo, mut t) = repo_with_config();
    let old = age::x25519::Identity::generate();
    t.klavo
        .add_machine(klavo::config::Machine {
            name: "old".into(),
            age: Team::pub_of(&old),
        })
        .unwrap();
    repo.write(".sops.yaml", &sops_yaml(&t.klavo, &[]));
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-m", "old machine"]);
    t.klavo.remove_member("old").unwrap();
    repo.write(".sops.yaml", &sops_yaml(&t.klavo, &[]));
    repo.git(&["add", "-A"]);
    repo.git(&["commit", "-m", "remove old"]);

    repo.write(
        "secrets/staging/former.yaml",
        &encrypt_yaml("a: 1\n", &[&t.ana, &t.ci, &old]),
    );
    repo.write(
        "secrets/staging/both.yaml",
        &encrypt_yaml("a: 1\n", &[&t.ana, &t.ci, &old, &t.stranger]),
    );
    let files = scan_repo(&repo);
    assert_eq!(
        state_of(&files, "secrets/staging/former.yaml"),
        &FileState::NeedsSync {
            rules_differ: false
        }
    );
    assert_eq!(
        state_of(&files, "secrets/staging/both.yaml"),
        &FileState::UnknownRecipients {
            keys: vec![Team::pub_of(&t.stranger)]
        }
    );
}

#[test]
fn recipients_are_reported_even_when_unknown() {
    let (repo, t) = repo_with_config();
    let stray = Team::pub_of(&t.stranger);
    repo.write(
        "secrets/staging/x.yaml",
        &encrypt_for_keys(
            Format::Yaml,
            "a: 1\n",
            &Rules::sops_default(),
            &[Team::pub_of(&t.ana), stray.clone()],
        ),
    );
    let files = scan_repo(&repo);
    let f = &files[0];
    assert_eq!(f.path, "secrets/staging/x.yaml");
    assert!(f.recipients.contains(&stray));
    assert!(f.state.needs_attention());
}

#[test]
fn effective_rules_defaults() {
    let sops = SopsYaml::parse(
        "creation_rules:\n  - path_regex: ^a/\n    age: age1x\n  - path_regex: ^b/\n    age: age1x\n    encrypted_regex: ^data$\n",
    )
    .unwrap();
    let rule = |i: usize| -> &CreationRule { &sops.rules()[i] };
    assert_eq!(effective_rules(rule(0)), Rules::sops_default());
    let r = effective_rules(rule(1));
    assert_eq!(r.encrypted_regex.as_deref(), Some("^data$"));
    assert_eq!(r.unencrypted_suffix, None);
}

#[test]
fn unreadable_reason_holds_no_file_content() {
    let (repo, _t) = repo_with_config();
    repo.write(
        "secrets/staging/dup.yaml",
        "SECRET_NAME: 1\nSECRET_NAME: 2\n",
    );
    repo.write("secrets/staging/bad.json", "{ \"SECRET_NAME\": ");
    let files = scan_repo(&repo);
    for path in ["secrets/staging/dup.yaml", "secrets/staging/bad.json"] {
        let FileState::Unreadable { reason } = state_of(&files, path) else {
            panic!("{path}: expected Unreadable");
        };
        assert!(!reason.contains("SECRET_NAME"), "{reason}");
        assert!(reason.starts_with("line "), "{reason}");
    }
}

#[test]
fn sops_files_in_other_formats_are_flagged() {
    let (repo, t) = repo_with_config();
    let both = [Team::pub_of(&t.ana), Team::pub_of(&t.ci)];
    repo.write(
        "secrets/staging/tls.key",
        &sops_binary("-----BEGIN PRIVATE KEY-----\n", &both),
    );
    repo.write(
        "secrets/staging/.env.production",
        &sops_binary("A=1\n", &[Team::pub_of(&t.ana)]),
    );
    repo.write("secrets/staging/app.ini", &sops_ini(&both));
    // Not sops files: plain text, JSON without metadata, INI without [sops].
    repo.write("secrets/staging/notes.txt", "hello\n");
    repo.write("secrets/staging/data.txt", "{\"a\": 1}\n");
    repo.write("secrets/staging/plain.ini", "[db]\npassword = x\n");
    // Outside every group, Klavo leaves them alone.
    repo.write("other/tls.key", &sops_binary("x", &[Team::pub_of(&t.ana)]));

    let files = scan_repo(&repo);
    let file = |p: &str| files.iter().find(|f| f.path == p).unwrap();
    for path in [
        "secrets/staging/tls.key",
        "secrets/staging/.env.production",
        "secrets/staging/app.ini",
    ] {
        assert_eq!(state_of(&files, path), &FileState::OtherFormat, "{path}");
        assert!(file(path).needs_attention(), "{path}");
        assert_eq!(file(path).format, None, "{path}");
        assert_eq!(file(path).group.as_deref(), Some("staging"), "{path}");
    }
    assert_eq!(file("secrets/staging/tls.key").recipients, both);
    assert_eq!(file("secrets/staging/app.ini").recipients, both);
    assert_eq!(
        file("secrets/staging/.env.production").recipients,
        [Team::pub_of(&t.ana)]
    );
    let listed: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    for hidden in [
        "secrets/staging/notes.txt",
        "secrets/staging/data.txt",
        "secrets/staging/plain.ini",
        "other/tls.key",
    ] {
        assert!(!listed.contains(&hidden), "{hidden} is listed: {listed:?}");
    }
}
