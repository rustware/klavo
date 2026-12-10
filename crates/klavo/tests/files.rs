mod common;

use common::repo::TempRepo;
use common::secrets::{
    Team, encrypt, encrypt_for_keys, encrypt_with_kms, encrypt_yaml, sops_binary, sops_ini,
    sops_yaml, team,
};
use klavo::config::{CreationRule, SopsYaml};
use klavo::files::{FileState, SecretFile, effective_rules, scan};
use klavo::sops::format::{Format, Rules};
use klavo::workspace::Workspace;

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
    assert_eq!(ok.format, Format::Yaml);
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
        &FileState::NonAge {
            unchecked_syntax: false
        }
    );
    assert_eq!(
        state_of(&files, "other/kms.yaml"),
        &FileState::NonAge {
            unchecked_syntax: false
        }
    );
    assert!(
        !FileState::NonAge {
            unchecked_syntax: false
        }
        .needs_attention()
    );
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
fn former_members_come_from_versions_with_overlapping_groups() {
    let (repo, mut t) = repo_with_config();
    let old = age::x25519::Identity::generate();
    t.klavo
        .add_machine(klavo::config::Machine {
            name: "old".into(),
            age: Team::pub_of(&old),
        })
        .unwrap();
    let overlapping = sops_yaml(&t.klavo, &[]).replacen(
        "  groups:\n",
        "  groups:\n    wide:\n      paths:\n        - \"**\"\n      members:\n        - ana\n",
        1,
    );
    assert!(overlapping.contains("    wide:\n"));
    repo.write(".sops.yaml", &overlapping);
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
    let files = scan_repo(&repo);
    assert_eq!(
        state_of(&files, "secrets/staging/former.yaml"),
        &FileState::NeedsSync {
            rules_differ: false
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
fn ini_and_binary_files_get_normal_states() {
    let (repo, t) = repo_with_config();
    let both = [Team::pub_of(&t.ana), Team::pub_of(&t.ci)];
    let only_ana = [Team::pub_of(&t.ana)];
    repo.write("secrets/staging/app.ini", &sops_ini(&both));
    repo.write(
        "secrets/staging/tls.key",
        &sops_binary("-----BEGIN\n", &both),
    );
    repo.write("secrets/staging/short.ini", &sops_ini(&only_ana));
    repo.write(
        "secrets/staging/.env.production",
        &sops_binary("A=1\n", &only_ana),
    );
    // In a group's paths, but without sops metadata: any file can be INI or
    // binary to sops, so these are not secret files.
    repo.write("secrets/staging/plain.ini", "[db]\npassword = x\n");
    repo.write("secrets/staging/README.md", "hello\n");
    repo.write("secrets/staging/data.key", "{\"a\": 1}\n");
    // Outside every group they are classified like any other file.
    repo.write("other/tls.key", &sops_binary("x", &only_ana));
    repo.write("other/notes.txt", "hello\n");

    let files = scan_repo(&repo);
    let file = |p: &str| files.iter().find(|f| f.path == p).unwrap();
    for (path, format) in [
        ("secrets/staging/app.ini", Format::Ini),
        ("secrets/staging/tls.key", Format::Binary),
    ] {
        assert_eq!(state_of(&files, path), &FileState::UpToDate, "{path}");
        assert_eq!(file(path).format, format, "{path}");
        assert_eq!(file(path).group.as_deref(), Some("staging"), "{path}");
        assert_eq!(file(path).recipients, both, "{path}");
        assert!(!file(path).needs_attention(), "{path}");
    }
    for path in [
        "secrets/staging/short.ini",
        "secrets/staging/.env.production",
    ] {
        assert_eq!(
            state_of(&files, path),
            &FileState::NeedsSync {
                rules_differ: false
            },
            "{path}"
        );
        assert_eq!(file(path).recipients, only_ana, "{path}");
        assert!(file(path).needs_attention(), "{path}");
    }
    assert_eq!(state_of(&files, "other/tls.key"), &FileState::NoGroup);
    let listed: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    for hidden in [
        "secrets/staging/plain.ini",
        "secrets/staging/README.md",
        "secrets/staging/data.key",
        "other/notes.txt",
    ] {
        assert!(!listed.contains(&hidden), "{hidden} is listed: {listed:?}");
    }
}

#[test]
fn ini_and_binary_files_for_unknown_or_non_age_keys() {
    let (repo, t) = repo_with_config();
    let stranger = Team::pub_of(&t.stranger);
    repo.write(
        "secrets/staging/a.ini",
        &sops_ini(&[Team::pub_of(&t.ana), stranger.clone()]),
    );
    repo.write(
        "secrets/staging/b.key",
        &sops_binary("x", &[Team::pub_of(&t.ana), stranger.clone()]),
    );
    repo.write(
        "secrets/staging/kms.ini",
        &sops_ini(&[Team::pub_of(&t.ana)]).replace(
            "lastmodified ",
            "kms__list_0__map_arn       = arn:aws:kms:x\nlastmodified ",
        ),
    );
    let files = scan_repo(&repo);
    for path in ["secrets/staging/a.ini", "secrets/staging/b.key"] {
        assert_eq!(
            state_of(&files, path),
            &FileState::UnknownRecipients {
                keys: vec![stranger.clone()]
            },
            "{path}"
        );
    }
    assert_eq!(
        state_of(&files, "secrets/staging/kms.ini"),
        &FileState::NonAge {
            unchecked_syntax: false
        }
    );
}

/// What real sops writes for an INI file with default rules, with its two
/// recipients swapped for the group's members.
#[test]
fn ini_written_by_sops_with_default_rules_is_up_to_date() {
    let (repo, t) = repo_with_config();
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/metadata/default.ini");
    let text = std::fs::read_to_string(fixture)
        .unwrap()
        .replace(
            "age19knczmy3u95jdm3x3g2ghhr70ec4g75y5dd3artc2e0cnw40sazsdpxtem",
            &Team::pub_of(&t.ana),
        )
        .replace(
            "age1rzg9nf5epv8csjq29fdg4ym77jm2kq5ffsa660q4naq2k0lddfws0hl4pl",
            &Team::pub_of(&t.ci),
        );
    repo.write("secrets/staging/app.ini", &text);
    let files = scan_repo(&repo);
    assert_eq!(
        state_of(&files, "secrets/staging/app.ini"),
        &FileState::UpToDate
    );
}

#[test]
fn large_and_non_json_files_are_skipped_without_reading() {
    let (repo, t) = repo_with_config();
    repo.write(
        "secrets/staging/ok.yaml",
        &encrypt_yaml("a: 1\n", &[&t.ana, &t.ci]),
    );
    let dir = repo.path().join("secrets/staging");
    // 20 MiB of `{`: over the limit, and it would parse as nothing useful.
    std::fs::write(dir.join("big.bin"), vec![b'{'; 20 * 1024 * 1024]).unwrap();
    std::fs::write(dir.join("logo.png"), b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR").unwrap();
    std::fs::write(dir.join("big.ini"), vec![b'a'; 20 * 1024 * 1024]).unwrap();
    let files = scan_repo(&repo);
    let listed: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(listed, ["secrets/staging/ok.yaml"]);
}

/// sops writes a plaintext value holding a backtick as `"""…"""` on one
/// line: such a file is still read as age-only.
#[test]
fn ini_with_a_quoted_plaintext_value_is_up_to_date() {
    let (repo, t) = repo_with_config();
    let rules = Rules {
        encrypted_regex: Some("^A$".into()),
        ..Rules::default()
    };
    let text = encrypt(
        Format::Ini,
        "[db]\nA = secret\nB = has`tick\n",
        &rules,
        &[&t.ana, &t.ci],
    );
    assert!(text.contains("B = \"\"\"has`tick\"\"\""), "{text}");
    let meta = klavo::sops::format::Metadata::read(Format::Ini, &text).unwrap();
    assert!(meta.age_only(), "{meta:?}");
    repo.write("secrets/staging/app.ini", &text);
    let files = scan_repo(&repo);
    assert!(
        matches!(
            state_of(&files, "secrets/staging/app.ini"),
            FileState::NeedsSync { .. } | FileState::UpToDate
        ),
        "{files:?}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_files_in_a_group_are_refused() {
    let (repo, t) = repo_with_config();
    repo.write(
        "elsewhere/db.yaml",
        &encrypt_yaml("a: 1\n", &[&t.ana, &t.ci]),
    );
    let staging = repo.path().join("secrets/staging");
    std::fs::create_dir_all(&staging).unwrap();
    std::os::unix::fs::symlink("../../elsewhere/db.yaml", staging.join("link.yaml")).unwrap();
    // A link outside every group is none of Klavo's business.
    std::os::unix::fs::symlink("db.yaml", repo.path().join("elsewhere/link.yaml")).unwrap();

    let files = scan_repo(&repo);
    let state = state_of(&files, "secrets/staging/link.yaml");
    let FileState::Refused { reason } = state else {
        panic!("expected Refused: {files:?}");
    };
    assert!(reason.contains("symbolic link"), "{reason}");
    assert!(state.needs_attention());
    assert_eq!(state_of(&files, "elsewhere/db.yaml"), &FileState::NoGroup);
    assert!(
        !files.iter().any(|f| f.path == "elsewhere/link.yaml"),
        "{files:?}"
    );
}

#[test]
fn same_file_under_two_paths_is_refused() {
    let (repo, t) = repo_with_config();
    repo.write(
        "secrets/staging/a.yaml",
        &encrypt_yaml("a: 1\n", &[&t.ana, &t.ci]),
    );
    let staging = repo.path().join("secrets/staging");
    std::fs::hard_link(staging.join("a.yaml"), staging.join("b.yaml")).unwrap();

    let files = scan_repo(&repo);
    for (path, other) in [("a", "b"), ("b", "a")] {
        let path = format!("secrets/staging/{path}.yaml");
        let FileState::Refused { reason } = state_of(&files, &path) else {
            panic!("expected Refused: {files:?}");
        };
        assert!(
            reason.contains(&format!("`secrets/staging/{other}.yaml`")),
            "{reason}"
        );
    }
}

#[cfg(unix)]
#[test]
fn repository_reached_through_a_link_still_works() {
    let (repo, t) = repo_with_config();
    repo.write(
        "secrets/staging/ok.yaml",
        &encrypt_yaml("a: 1\n", &[&t.ana, &t.ci]),
    );
    let links = tempfile::tempdir().unwrap();
    let via = links.path().join("repo");
    std::os::unix::fs::symlink(repo.path(), &via).unwrap();

    let ws = Workspace::find(&via).unwrap();
    let cfg = ws.load().unwrap().unwrap();
    let files = scan(&ws, &cfg).unwrap();
    assert_eq!(
        state_of(&files, "secrets/staging/ok.yaml"),
        &FileState::UpToDate
    );
}
