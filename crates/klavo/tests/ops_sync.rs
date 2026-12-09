mod common;

use age::x25519::Identity;
use common::fake_agent::{Calls, FakeAgent, proof, seeded_key};
use common::repo::TempRepo;
use common::secrets::{encrypt_for_keys, encrypt_with_kms, sops_binary, sops_yaml};
use klavo::Error;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::config::{Group, Klavo, Machine, Person, SopsYaml};
use klavo::files::FileState;
use klavo::key::derive;
use klavo::ops::{self, Access, Ctx, MemberKind, SyncPlan};
use klavo::prompt::NoPrompt;
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;
use klavo_sops::{Format, PlainDoc, Rules, SopsFile};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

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

/// A person whose age key is the one their SSH key (seed) derives.
fn person(name: &str, seed: u8) -> (Person, Identity) {
    let key = seeded_key(seed);
    let (mut a, _) = agent_with(vec![key.clone()]);
    let derived = derive(&mut a, &agent_key(&key)).unwrap();
    let person = Person {
        name: name.into(),
        proof: Some(proof(&key, &derived.recipient)),
        ssh: derived.ssh,
        age: derived.recipient,
    };
    (person, derived.identity)
}

fn fingerprint(seed: u8) -> String {
    agent_key(&seeded_key(seed)).fingerprint()
}

fn pub_of(id: &Identity) -> String {
    id.to_public().to_string()
}

/// ana (key 1) and ben (key 2), the machine ci, and a stranger nobody
/// lists. `secrets/staging/**` belongs to `staging`, `secrets/prod/**` to
/// `prod` (ana only).
struct Fx {
    repo: TempRepo,
    ana: Person,
    ana_id: Identity,
    ben: Person,
    ben_id: Identity,
    ci: Identity,
    stranger: Identity,
}

impl Fx {
    fn new(members: &[&str]) -> Fx {
        let (ana, ana_id) = person("ana", 1);
        let (ben, ben_id) = person("ben", 2);
        let fx = Fx {
            repo: TempRepo::new(),
            ana,
            ana_id,
            ben,
            ben_id,
            ci: Identity::generate(),
            stranger: Identity::generate(),
        };
        fx.set_members(members, &[]);
        fx
    }

    fn klavo(&self, members: &[&str]) -> Klavo {
        let mut k = Klavo::new();
        k.add_person(self.ana.clone()).unwrap();
        k.add_person(self.ben.clone()).unwrap();
        k.add_machine(Machine {
            name: "ci".into(),
            age: pub_of(&self.ci),
        })
        .unwrap();
        k.add_group(Group {
            name: "staging".into(),
            paths: vec!["secrets/staging/**".into()],
            members: members.iter().map(|m| m.to_string()).collect(),
        })
        .unwrap();
        k.add_group(Group {
            name: "prod".into(),
            paths: vec!["secrets/prod/**".into()],
            members: vec!["ana".into()],
        })
        .unwrap();
        k
    }

    /// Writes `.sops.yaml` with `members` in staging and commits everything.
    fn set_members(&self, members: &[&str], unmanaged: &[&str]) {
        self.write_config(members, unmanaged);
        self.commit("config");
    }

    fn write_config(&self, members: &[&str], unmanaged: &[&str]) {
        self.repo
            .write(".sops.yaml", &sops_yaml(&self.klavo(members), unmanaged));
    }

    fn commit(&self, message: &str) {
        self.repo.git(&["add", "-A"]);
        self.repo.git(&["commit", "-m", message]);
    }

    fn key_of(&self, who: &str) -> String {
        match who {
            "ana" => self.ana.age.clone(),
            "ben" => self.ben.age.clone(),
            "ci" => pub_of(&self.ci),
            "stranger" => pub_of(&self.stranger),
            other => panic!("nobody named {other}"),
        }
    }

    /// `src` encrypted for `who` with `rules`.
    fn secret_with(&self, path: &str, src: &str, rules: &Rules, who: &[&str]) {
        let keys: Vec<String> = who.iter().map(|w| self.key_of(w)).collect();
        self.repo
            .write(path, &encrypt_for_keys(Format::Yaml, src, rules, &keys));
    }

    fn secret(&self, path: &str, who: &[&str]) {
        self.secret_with(path, SRC, &Rules::sops_default(), who);
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.repo.path().join(path)).unwrap()
    }

    fn sops(&self, path: &str) -> SopsFile {
        SopsFile::parse(Format::Yaml, &self.read(path)).unwrap()
    }

    fn head(&self) -> String {
        self.repo.git(&["rev-parse", "HEAD"]).trim().into()
    }

    fn branch(&self) -> String {
        self.repo.git(&["branch", "--show-current"]).trim().into()
    }
}

const SRC: &str = "db:\n    password: hunter2\n    user: app\ntoken: abc123\n";

fn plain() -> PlainDoc {
    PlainDoc::parse(Format::Yaml, SRC).unwrap()
}

fn unlock_as(seed: u8) -> (Unlock, Spy) {
    let (a, calls) = agent_with(vec![seeded_key(seed)]);
    (Unlock::new(vec![a], vec![], vec![], false), calls)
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

/// The plan for a sync that commits.
fn plan(fx: &Fx, unlock: &mut Unlock) -> SyncPlan {
    run(&fx.repo, unlock, |ctx| ops::plan(ctx, false)).unwrap()
}

/// Every `ENC[…]` string in a file's text, in order.
fn enc_strings(text: &str) -> Vec<String> {
    text.split("ENC[")
        .skip(1)
        .map(|rest| format!("ENC[{}]", rest.split(']').next().unwrap()))
        .collect()
}

#[test]
fn status_counts() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.write_config(&["ana", "ci"], &["^legacy/"]);
    fx.secret("secrets/staging/ok.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/short.yaml", &["ana"]);
    fx.secret("legacy/old.yaml", &["stranger"]);
    fx.commit("files");

    let (mut unlock, calls) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.needs_attention());
    assert_eq!(status.files.len(), 3);
    assert_eq!(status.unmanaged_rules, 1);
    assert!(!status.machine);
    assert_eq!(
        status.me.as_ref().and_then(|m| m.name.as_deref()),
        Some("ana")
    );
    assert_eq!(status.klavo.people.len(), 2);
    let state = |p: &str| {
        status
            .files
            .iter()
            .find(|f| f.path == p)
            .map(|f| f.state.clone())
            .unwrap()
    };
    assert_eq!(state("secrets/staging/ok.yaml"), FileState::UpToDate);
    assert_eq!(state("legacy/old.yaml"), FileState::NotManaged);
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn status_without_attention() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/ok.yaml", &["ana", "ci"]);
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(!status.needs_attention());
}

#[test]
fn status_me_is_none_when_it_would_have_to_ask() {
    let fx = Fx::new(&["ana", "ci"]);
    // Two keys nobody lists: picking one would mean asking.
    let (a, calls) = agent_with(vec![seeded_key(7), seeded_key(8)]);
    let mut unlock = Unlock::new(vec![a], vec![], vec![], false);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.me.is_none());
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn plan_gains_and_losses() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b.yaml", &["ana", "ci"]);
    fx.commit("files");
    // ben granted, ci revoked.
    fx.set_members(&["ana", "ben"], &[]);

    let (mut unlock, calls) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.unreadable.is_empty());
    assert!(p.blocked.is_empty());
    let paths: Vec<&str> = p.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["secrets/staging/a.yaml", "secrets/staging/b.yaml"]);
    for f in &p.files {
        assert_eq!(f.group, "staging");
        assert_eq!(
            f.gains,
            [Access {
                who: "ben".into(),
                kind: MemberKind::Person {
                    fingerprint: fingerprint(2)
                },
                key: fx.ben.age.clone(),
            }]
        );
        assert!(
            f.gains[0].kind
                == MemberKind::Person {
                    fingerprint: fingerprint(2)
                }
        );
        assert!(fingerprint(2).starts_with("SHA256:"));
        assert_eq!(
            f.loses,
            [Access {
                who: "ci".into(),
                kind: MemberKind::Machine,
                key: pub_of(&fx.ci),
            }]
        );
        assert!(f.unknown.is_empty());
        assert!(f.new_data_key);
        assert!(!f.rules_change);
    }
    // One derivation, to check the files can be read.
    assert_eq!(calls.lock().unwrap().sign, 1);
}

#[test]
fn plan_of_up_to_date_files_is_empty() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.files.is_empty() && p.unreadable.is_empty() && p.blocked.is_empty());
}

#[test]
fn gain_only_rewraps() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let before = fx.read("secrets/staging/a.yaml");

    let (mut unlock, calls) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1);
    assert!(!p.files[0].new_data_key);
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/a.yaml"]);

    let after = fx.read("secrets/staging/a.yaml");
    assert!(!enc_strings(&before).is_empty());
    assert_eq!(enc_strings(&before), enc_strings(&after));
    assert_eq!(
        fx.sops("secrets/staging/a.yaml")
            .decrypt(&fx.ben_id)
            .unwrap(),
        plain()
    );
    assert_eq!(
        fx.sops("secrets/staging/a.yaml").decrypt(&fx.ci).unwrap(),
        plain()
    );
    // On the default branch: a new branch named after the date.
    let published = synced.published.unwrap();
    assert_eq!(published.branch.as_deref(), Some("klavo/sync-1970-01-01"));
    assert!(published.pushed);
    assert_eq!(fx.branch(), "klavo/sync-1970-01-01");
    assert_eq!(calls.lock().unwrap().sign, 1);
}

#[test]
fn loss_rotates() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana"], &[]);
    let before = fx.read("secrets/staging/a.yaml");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.files[0].new_data_key);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();

    let after = fx.read("secrets/staging/a.yaml");
    let (old, new) = (enc_strings(&before), enc_strings(&after));
    assert_eq!(old.len(), new.len());
    assert!(new.iter().all(|e| !old.contains(e)), "{old:?} {new:?}");
    let file = fx.sops("secrets/staging/a.yaml");
    assert!(matches!(
        file.decrypt(&fx.ci),
        Err(klavo_sops::Error::NotARecipient)
    ));
    assert_eq!(file.decrypt(&fx.ana_id).unwrap(), plain());
    assert_eq!(file.recipients(), std::slice::from_ref(&fx.ana.age));
}

#[test]
fn unknown_kept_unless_dropped() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci", "stranger"]);
    fx.secret(
        "secrets/staging/only.yaml",
        &["ana", "ci", "ben", "stranger"],
    );
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let stranger = pub_of(&fx.stranger);

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let paths: Vec<&str> = p.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        ["secrets/staging/a.yaml", "secrets/staging/only.yaml"]
    );
    for f in &p.files {
        assert_eq!(f.unknown, std::slice::from_ref(&stranger));
        assert!(f.loses.is_empty());
    }
    let only_before = fx.read("secrets/staging/only.yaml");
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    // Only the file with another change (ben gains) is written.
    assert_eq!(synced.written, ["secrets/staging/a.yaml"]);
    assert!(synced.published.is_none());
    assert_eq!(fx.read("secrets/staging/only.yaml"), only_before);
    let a = fx.sops("secrets/staging/a.yaml");
    assert!(a.recipients().contains(&stranger));
    assert_eq!(a.decrypt(&fx.ben_id).unwrap(), plain());

    // Dropped: gone, with a new data key.
    let before = fx.read("secrets/staging/a.yaml");
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 2);
    let synced = run(&fx.repo, &mut unlock, |ctx| ops::apply(ctx, &p, true, true)).unwrap();
    assert_eq!(
        synced.written,
        ["secrets/staging/a.yaml", "secrets/staging/only.yaml"]
    );
    let after = fx.read("secrets/staging/a.yaml");
    let a = fx.sops("secrets/staging/a.yaml");
    assert!(!a.recipients().contains(&stranger));
    assert!(matches!(
        a.decrypt(&fx.stranger),
        Err(klavo_sops::Error::NotARecipient)
    ));
    let old = enc_strings(&before);
    assert!(enc_strings(&after).iter().all(|e| !old.contains(e)));
}

#[test]
fn rules_change_that_exposes_is_blocked() {
    let fx = Fx::new(&["ana", "ci"]);
    let suffix = Rules {
        encrypted_suffix: Some("_secret".into()),
        ..Rules::default()
    };
    fx.secret_with(
        "secrets/staging/suffix.yaml",
        "password: hunter2\n",
        &suffix,
        &["ana", "ci"],
    );
    let regex = Rules {
        unencrypted_regex: Some("^x$".into()),
        ..Rules::default()
    };
    fx.secret_with(
        "secrets/staging/regex.yaml",
        "x: 1\napi_unencrypted: s3cr3t-value\n",
        &regex,
        &["ana", "ci"],
    );
    fx.commit("files");
    let regex_before = fx.read("secrets/staging/regex.yaml");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1);
    let f = &p.files[0];
    assert_eq!(f.path, "secrets/staging/suffix.yaml");
    assert!(f.rules_change && f.new_data_key);
    assert!(f.gains.is_empty() && f.loses.is_empty());

    assert_eq!(p.blocked.len(), 1);
    let (path, reason) = &p.blocked[0];
    assert_eq!(path, "secrets/staging/regex.yaml");
    assert!(reason.contains("api_unencrypted"), "{reason}");
    assert!(!reason.contains("s3cr3t"), "{reason}");

    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/suffix.yaml"]);
    let file = fx.sops("secrets/staging/suffix.yaml");
    assert_eq!(file.metadata.rules, Rules::sops_default());
    assert!(
        fx.read("secrets/staging/suffix.yaml")
            .contains("password: ENC[")
    );
    assert_eq!(fx.read("secrets/staging/regex.yaml"), regex_before);
}

#[test]
fn plaintext_and_broken_files_are_blocked() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.repo.write("secrets/staging/plain.yaml", "a: 1\n");
    fx.repo
        .write("secrets/staging/conflict.yaml", "<<<<<<< HEAD\na: [\n");
    fx.commit("files");
    let (mut unlock, calls) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let blocked: Vec<&str> = p.blocked.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        blocked,
        [
            "secrets/staging/conflict.yaml",
            "secrets/staging/plain.yaml"
        ]
    );
    assert!(p.files.is_empty());
    // Nothing to decrypt: no approval.
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn tampered_file_is_blocked_without_its_content() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    // Swap two encrypted values: the MAC no longer matches.
    let text = fx.read("secrets/staging/a.yaml");
    let enc = enc_strings(&text);
    let swapped = text
        .replacen(&enc[0], "@@", 1)
        .replacen(&enc[1], &enc[0], 1)
        .replacen("@@", &enc[1], 1);
    fx.repo.write("secrets/staging/a.yaml", &swapped);
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.files.is_empty());
    assert_eq!(p.blocked.len(), 1);
    let reason = &p.blocked[0].1;
    assert!(
        !reason.contains("password") && !reason.contains("hunter2"),
        "{reason}"
    );
}

#[test]
fn unreadable_files_listed() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/ci-only.yaml", &["ci"]);
    fx.commit("files");
    let before = fx.read("secrets/staging/ci-only.yaml");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.unreadable, ["secrets/staging/ci-only.yaml"]);
    assert!(p.files.is_empty());
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert!(synced.written.is_empty());
    assert!(synced.published.is_none());
    assert_eq!(fx.read("secrets/staging/ci-only.yaml"), before);
}

#[test]
fn sync_refuses_uncommitted_sops_yaml() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    let before = fx.read("secrets/staging/a.yaml");

    let (mut unlock, _) = unlock_as(1);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::grant(ctx, "ben", "staging", true)
    })
    .unwrap();
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1);
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap_err();
    assert!(
        matches!(&err, Error::Dirty { files } if files.contains(&".sops.yaml".to_string())),
        "{err:?}"
    );
    assert_eq!(fx.read("secrets/staging/a.yaml"), before);

    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/a.yaml"]);
    assert!(synced.published.is_none());
    assert_eq!(
        fx.sops("secrets/staging/a.yaml")
            .decrypt(&fx.ben_id)
            .unwrap(),
        plain()
    );
}

#[test]
fn sync_refuses_uncommitted_secret_file() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana"], &[]);
    // Changed again, not committed.
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap_err();
    assert!(
        matches!(&err, Error::Dirty { files } if files == &["secrets/staging/a.yaml".to_string()]),
        "{err:?}"
    );
}

#[test]
fn sync_on_feature_branch_commits_there() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.repo.git(&["push"]);
    fx.repo.git(&["checkout", "-b", "klavo/onboard-ben"]);
    fx.set_members(&["ana", "ci", "ben"], &[]);
    fx.repo.git(&["push", "-u", "origin", "klavo/onboard-ben"]);

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    let published = synced.published.unwrap();
    assert_eq!(published.branch.as_deref(), Some("klavo/onboard-ben"));
    assert!(published.pushed, "{published:?}");
    assert_eq!(fx.branch(), "klavo/onboard-ben");
    let remote = fx.repo.origin_git(&["rev-parse", "klavo/onboard-ben"]);
    assert_eq!(remote.trim(), fx.head());
    let changed = fx.repo.git(&["show", "--name-only", "--format=", "HEAD"]);
    assert_eq!(changed.trim(), "secrets/staging/a.yaml");
}

#[test]
fn failure_midway_commits_nothing() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a/one.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b/two.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let head = fx.head();
    let two_before = fx.read("secrets/staging/b/two.yaml");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 2);
    let second = fx.repo.path().join("secrets/staging/b/two.yaml");
    let read_only = ReadOnly::new(&second);
    let result = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    });
    drop(read_only);

    match result {
        Err(Error::SyncFailed {
            written,
            failed,
            reason,
        }) => {
            assert_eq!(written, ["secrets/staging/a/one.yaml"]);
            assert_eq!(failed, "secrets/staging/b/two.yaml");
            assert!(!reason.is_empty());
        }
        other => panic!("expected SyncFailed, got {other:?}"),
    }
    let one = fx.sops("secrets/staging/a/one.yaml");
    assert_eq!(one.decrypt(&fx.ben_id).unwrap(), plain());
    assert_eq!(one.decrypt(&fx.ana_id).unwrap(), plain());
    assert_eq!(fx.read("secrets/staging/b/two.yaml"), two_before);
    assert_eq!(fx.head(), head);
    assert_eq!(fx.branch(), "main");
    let leftovers: Vec<_> = std::fs::read_dir(fx.repo.path().join("secrets/staging/a"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, ["one.yaml"]);
}

/// Makes a file (and, on Unix, its directory) read-only until dropped.
struct ReadOnly {
    file: std::path::PathBuf,
}

impl ReadOnly {
    fn new(file: &std::path::Path) -> ReadOnly {
        set_read_only(file, true);
        ReadOnly {
            file: file.to_path_buf(),
        }
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        set_read_only(&self.file, false);
    }
}

#[cfg(unix)]
fn set_read_only(file: &std::path::Path, on: bool) {
    use std::os::unix::fs::PermissionsExt;
    let dir = file.parent().unwrap();
    let (f, d) = if on { (0o444, 0o555) } else { (0o644, 0o755) };
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(f)).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(d)).unwrap();
}

#[cfg(windows)]
fn set_read_only(file: &std::path::Path, on: bool) {
    let mut perms = std::fs::metadata(file).unwrap().permissions();
    perms.set_readonly(on);
    std::fs::set_permissions(file, perms).unwrap();
}

fn ben_access(seed: u8, age: &str) -> Access {
    Access {
        who: "ben".into(),
        kind: MemberKind::Person {
            fingerprint: fingerprint(seed),
        },
        key: age.into(),
    }
}

#[test]
fn remove_then_sync_rotates() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ben"]);
    fx.secret("secrets/staging/b.yaml", &["ana", "ben", "stranger"]);
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    run(&fx.repo, &mut unlock, |ctx| ops::remove(ctx, "ben", false)).unwrap();

    // ben is no longer listed, but he was: his key is a loss, not unknown.
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    let state = |p: &str| {
        status
            .files
            .iter()
            .find(|f| f.path == p)
            .unwrap()
            .state
            .clone()
    };
    assert_eq!(
        state("secrets/staging/a.yaml"),
        FileState::NeedsSync {
            rules_differ: false
        }
    );
    assert_eq!(
        state("secrets/staging/b.yaml"),
        FileState::UnknownRecipients {
            keys: vec![pub_of(&fx.stranger)]
        }
    );
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 2);
    for f in &p.files {
        assert_eq!(f.loses, [ben_access(2, &fx.ben.age)], "{}", f.path);
        assert!(f.gains.is_empty());
        assert!(f.new_data_key);
    }
    // A key nobody was ever listed with stays unknown.
    assert!(p.files[0].unknown.is_empty());
    assert_eq!(p.files[1].unknown, [pub_of(&fx.stranger)]);

    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert_eq!(synced.written.len(), 2);
    for path in ["secrets/staging/a.yaml", "secrets/staging/b.yaml"] {
        let file = fx.sops(path);
        assert!(matches!(
            file.decrypt(&fx.ben_id),
            Err(klavo_sops::Error::NotARecipient)
        ));
        assert_eq!(file.decrypt(&fx.ana_id).unwrap(), plain());
    }
    assert!(
        fx.sops("secrets/staging/b.yaml")
            .recipients()
            .contains(&pub_of(&fx.stranger))
    );
}

#[test]
fn replaced_key_is_a_loss() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ben"]);
    fx.commit("files");
    let (new_ben, _) = person("ben", 3);
    let sops = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
    let mut k = sops.klavo().unwrap().clone();
    k.set_person_keys(
        "ben",
        new_ben.ssh.clone(),
        new_ben.age.clone(),
        new_ben.proof.clone(),
    )
    .unwrap();
    fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
    fx.commit("ben's new key");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1);
    let f = &p.files[0];
    assert_eq!(f.gains, [ben_access(3, &new_ben.age)]);
    assert_eq!(f.loses, [ben_access(2, &fx.ben.age)]);
    assert!(f.unknown.is_empty());
    assert!(f.new_data_key);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert!(matches!(
        fx.sops("secrets/staging/a.yaml").decrypt(&fx.ben_id),
        Err(klavo_sops::Error::NotARecipient)
    ));
}

#[test]
fn apply_refuses_a_plan_that_changed() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana"], &[]);
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let before = fx.read("secrets/staging/a.yaml");
    // Someone grants ben before the plan is applied.
    fx.set_members(&["ana", "ben"], &[]);
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap_err();
    assert!(matches!(err, Error::PlanChanged), "{err:?}");
    assert!(err.to_string().contains("klavo sync"));
    assert_eq!(fx.read("secrets/staging/a.yaml"), before);
}

#[test]
fn non_age_file_in_a_group_is_blocked() {
    let fx = Fx::new(&["ana"]);
    fx.repo.write(
        "secrets/staging/kms.yaml",
        &encrypt_with_kms("a: 1\n", &[&fx.ana_id, &fx.ci]),
    );
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.needs_attention());
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.blocked.len(), 1);
    assert_eq!(p.blocked[0].0, "secrets/staging/kms.yaml");
    assert!(p.blocked[0].1.contains("KMS"), "{}", p.blocked[0].1);
}

#[cfg(unix)]
#[test]
fn commit_failure_lists_written_files() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let hook = fx.repo.path().join(".git/hooks/pre-commit");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let head = fx.head();

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap_err();
    match &err {
        Error::NotCommitted { files, branch, .. } => {
            assert_eq!(files, &["secrets/staging/a.yaml".to_string()]);
            assert_eq!(branch.as_deref(), Some("klavo/sync-1970-01-01"));
        }
        other => panic!("expected NotCommitted, got {other:?}"),
    }
    let text = err.to_string();
    for part in [
        "secrets/staging/a.yaml",
        "`klavo/sync-1970-01-01`",
        "git commit -- secrets/staging/a.yaml",
        "git push -u origin klavo/sync-1970-01-01",
        "git checkout main",
        "git branch -D klavo/sync-1970-01-01",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(!text.contains("klavo sync"), "{text}");
    assert_eq!(fx.head(), head);
    assert_eq!(
        fx.sops("secrets/staging/a.yaml")
            .decrypt(&fx.ben_id)
            .unwrap(),
        plain()
    );
}

#[test]
fn status_survives_agent_errors() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    fx.commit("files");
    let broken = FakeAgent::new(vec![seeded_key(1)]).reply_with(vec![klavo::agent::wire::FAILURE]);
    let a = Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(broken));
    let mut unlock = Unlock::new(vec![a], vec![], vec![], false);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.me.is_none());
    assert_eq!(status.files.len(), 1);
    assert!(status.needs_attention());

    // A key named with --key that no agent holds is still an error.
    let (mut unlock, _) = unlock_as(1);
    let missing = fingerprint(9);
    let err = run_key(&fx.repo, &mut unlock, Some(&missing), ops::status).unwrap_err();
    assert!(matches!(err, Error::KeyNotFound { .. }), "{err:?}");
}

#[test]
fn file_in_other_format_is_blocked_with_how_to_rotate_it() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.repo.write(
        "secrets/staging/tls.key",
        &sops_binary("key\n", &[fx.key_of("ana"), fx.key_of("ben")]),
    );
    fx.commit("files");
    fx.set_members(&["ana"], &[]);
    let (mut unlock, _) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.needs_attention());
    let p = plan(&fx, &mut unlock);
    assert!(p.files.is_empty(), "{p:?}");
    assert_eq!(p.blocked.len(), 1, "{p:?}");
    let (path, reason) = &p.blocked[0];
    assert_eq!(path, "secrets/staging/tls.key");
    assert!(
        reason.contains("sops updatekeys secrets/staging/tls.key"),
        "{reason}"
    );
    assert!(reason.contains(".yaml"), "{reason}");
}

#[test]
fn plaintext_file_is_blocked_with_the_way_out() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.repo.write("secrets/staging/plain.yaml", "a: 1\n");
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let path = "secrets/staging/plain.yaml";
    assert_eq!(
        p.blocked,
        [(
            path.to_string(),
            Error::PlaintextInGroup { path: path.into() }.to_string()
        )]
    );
}

/// Writes `.sops.yaml` with ben's entry changed by `edit`, as only a hand
/// edit can produce, and commits it.
fn hand_edit_ben(fx: &Fx, edit: impl FnOnce(&mut Person)) {
    let sops = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
    let mut k = sops.klavo().unwrap().clone();
    let ben = k.people.iter_mut().find(|p| p.name == "ben").unwrap();
    edit(ben);
    fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
    fx.commit("ben's entry, by hand");
}

fn expect_unproven(err: &Error, who: &[&str]) {
    match err {
        Error::Unproven { names } => assert_eq!(names, who),
        other => panic!("expected Unproven, got {other:?}"),
    }
    let text = err.to_string();
    assert!(text.contains("klavo onboard"), "{text}");
    assert!(text.contains("on this branch"), "{text}");
}

#[test]
fn hand_edited_age_key_is_refused() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ben"]);
    fx.commit("files");
    // ben's SSH key and proof stay; the age key is someone else's.
    let stranger = pub_of(&fx.stranger);
    hand_edit_ben(&fx, |ben| ben.age = stranger);
    let (mut unlock, calls) = unlock_as(1);
    let err = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, false)).unwrap_err();
    expect_unproven(&err, &["ben"]);
    // Refused before anything is decrypted.
    assert_eq!(calls.lock().unwrap().sign, 0);

    // The way out works: ben lists the key his SSH key gives again.
    let (mut bens, _) = unlock_as(2);
    run(&fx.repo, &mut bens, |ctx| {
        ops::onboard(ctx, &[], None, false)
    })
    .unwrap();
    let p = plan(&fx, &mut unlock);
    assert!(p.files.is_empty(), "{p:?}");
}

#[test]
fn someone_elses_ssh_key_with_another_age_key_is_refused() {
    let fx = Fx::new(&["ana"]);
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    fx.commit("files");
    // dave's real public SSH key, listed by someone else (key 6) with
    // their own age key. Klavo derives nothing here: only a proof can tell.
    let dave_ssh = agent_key(&seeded_key(5)).public_line();
    let theirs = pub_of(&fx.stranger);
    for proof in [
        None,
        Some(proof(&seeded_key(6), &theirs)),
        fx.ana.proof.clone(),
    ] {
        let sops = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
        let mut k = sops.klavo().unwrap().clone();
        k.people.retain(|p| p.name != "dave");
        k.add_person(Person {
            name: "dave".into(),
            ssh: dave_ssh.clone(),
            age: theirs.clone(),
            proof,
        })
        .unwrap();
        k.groups[0].members = vec!["ana".into(), "dave".into()];
        fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
        fx.commit("dave");
        let (mut unlock, _) = unlock_as(1);
        let err = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, false)).unwrap_err();
        expect_unproven(&err, &["dave"]);
    }
}

/// A person first listed with the wrong age key used to block every sync
/// for good once listed correctly. Their proof is what counts now.
#[test]
fn wrong_first_listing_is_fixed_by_onboarding() {
    let fx = Fx::new(&["ana", "ben"]);
    let stranger = pub_of(&fx.stranger);
    // Rewrite the history: ben's oldest listing has the wrong age key.
    fx.repo.git(&["reset", "--hard", "HEAD~1"]);
    let sops = SopsYaml::parse(&sops_yaml(&fx.klavo(&["ana", "ben"]), &[])).unwrap();
    let mut k = sops.klavo().unwrap().clone();
    let ben = k.people.iter_mut().find(|p| p.name == "ben").unwrap();
    ben.age = stranger;
    ben.proof = None;
    fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
    fx.commit("ben, listed by hand");
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    fx.commit("files");

    let (mut unlock, _) = unlock_as(1);
    let err = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, false)).unwrap_err();
    expect_unproven(&err, &["ben"]);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert_eq!(status.unproven, ["ben"]);
    assert!(status.needs_attention());

    // ben onboards on this branch; then the sync goes through.
    let (mut bens, _) = unlock_as(2);
    run(&fx.repo, &mut bens, |ctx| {
        ops::onboard(ctx, &[], None, false)
    })
    .unwrap();
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1, "{p:?}");
    assert_eq!(p.files[0].gains, [ben_access(2, &fx.ben.age)]);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.unproven.is_empty());
}

#[test]
fn missing_proof_needs_attention() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/ok.yaml", &["ana", "ci"]);
    fx.commit("files");
    hand_edit_ben(&fx, |ben| ben.proof = None);
    let (mut unlock, calls) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert_eq!(status.unproven, ["ben"]);
    assert!(status.needs_attention());
    assert_eq!(calls.lock().unwrap().sign, 0);
}

/// After a failure midway, the files already written count as up to date;
/// the next run commits them along with the rest.
#[test]
fn rerun_after_a_failure_commits_every_rotated_file() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a/one.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b/two.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let second = fx.repo.path().join("secrets/staging/b/two.yaml");
    let read_only = ReadOnly::new(&second);
    let failed = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    });
    drop(read_only);
    assert!(
        matches!(failed, Err(Error::SyncFailed { .. })),
        "{failed:?}"
    );

    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1, "{p:?}");
    assert_eq!(p.leftovers, ["secrets/staging/a/one.yaml"], "{p:?}");
    run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    let committed = fx.repo.git(&["show", "--name-only", "--format=", "HEAD"]);
    let mut committed: Vec<&str> = committed.lines().collect();
    committed.sort();
    assert_eq!(
        committed,
        ["secrets/staging/a/one.yaml", "secrets/staging/b/two.yaml"]
    );
    for path in ["secrets/staging/a/one.yaml", "secrets/staging/b/two.yaml"] {
        assert_eq!(
            fx.sops(path).decrypt(&fx.ben_id).unwrap(),
            plain(),
            "{path}"
        );
    }
    assert!(fx.repo.git(&["status", "--porcelain"]).trim().is_empty());
}

/// A value set with `klavo set` in another group and not committed yet.
fn set_uncommitted(fx: &Fx, path: &str) {
    let (mut unlock, _) = unlock_as(1);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::set(ctx, path, "token", Zeroizing::new("changed".into()))
    })
    .unwrap();
}

#[test]
fn uncommitted_change_in_another_group_is_refused() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.secret("secrets/prod/p.yaml", &["ana"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    set_uncommitted(&fx, "secrets/prod/p.yaml");
    let staging_before = fx.read("secrets/staging/a.yaml");
    let prod_after_set = fx.read("secrets/prod/p.yaml");
    let head = fx.head();

    // Refused before anything is asked: no approval.
    let (mut unlock, calls) = unlock_as(1);
    let err = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, false)).unwrap_err();
    assert!(
        matches!(&err, Error::Dirty { files } if files == &["secrets/prod/p.yaml".to_string()]),
        "{err:?}"
    );
    assert!(err.to_string().contains("commit or stash"), "{err}");
    assert_eq!(calls.lock().unwrap().sign, 0);

    // A plan made without committing in mind can't sweep it in either.
    let p = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, true)).unwrap();
    assert!(p.leftovers.is_empty(), "{p:?}");
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap_err();
    assert!(matches!(&err, Error::Dirty { .. }), "{err:?}");
    assert_eq!(fx.read("secrets/staging/a.yaml"), staging_before);
    assert_eq!(fx.read("secrets/prod/p.yaml"), prod_after_set);
    assert_eq!(fx.head(), head);
    assert_eq!(fx.branch(), "main");

    // Without a commit, nothing is swept, so nothing is refused.
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/a.yaml"]);
    assert!(synced.published.is_none());
    assert_eq!(fx.read("secrets/prod/p.yaml"), prod_after_set);
}

#[test]
fn hand_changed_file_in_the_synced_group_is_refused() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b.yaml", &["ana"]);
    fx.commit("files");
    // ci leaves: a.yaml needs a sync, b.yaml is up to date.
    fx.set_members(&["ana"], &[]);
    // b.yaml changed by hand, still encrypted for the group.
    fx.secret_with(
        "secrets/staging/b.yaml",
        "token: other\n",
        &Rules::sops_default(),
        &["ana"],
    );
    let a_before = fx.read("secrets/staging/a.yaml");
    let (mut unlock, calls) = unlock_as(1);
    let err = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, false)).unwrap_err();
    assert!(
        matches!(&err, Error::Dirty { files } if files == &["secrets/staging/b.yaml".to_string()]),
        "{err:?}"
    );
    assert_eq!(calls.lock().unwrap().sign, 0);
    assert_eq!(fx.read("secrets/staging/a.yaml"), a_before);
}

/// Only files whose committed version needed a sync count as left over
/// from one; the rest of the working tree stays out of the commit.
#[test]
fn rerun_commits_only_what_an_earlier_sync_left() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a/one.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b/two.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let read_only = ReadOnly::new(&fx.repo.path().join("secrets/staging/b/two.yaml"));
    let failed = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    });
    drop(read_only);
    assert!(
        matches!(failed, Err(Error::SyncFailed { .. })),
        "{failed:?}"
    );
    // Something unrelated to the sync, outside every group.
    fx.repo.write("README.md", "changed\n");

    let p = plan(&fx, &mut unlock);
    assert_eq!(p.leftovers, ["secrets/staging/a/one.yaml"]);
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/b/two.yaml"]);
    let committed = fx.repo.git(&["show", "--name-only", "--format=", "HEAD"]);
    let mut committed: Vec<&str> = committed.lines().collect();
    committed.sort();
    assert_eq!(
        committed,
        ["secrets/staging/a/one.yaml", "secrets/staging/b/two.yaml"]
    );
    let left = fx.repo.git(&["status", "--porcelain"]);
    assert_eq!(left.trim(), "M README.md");
}
