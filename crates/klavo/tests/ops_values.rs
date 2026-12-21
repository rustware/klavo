mod common;

use age::x25519::Identity;
use common::fake_agent::{Calls, FakeAgent, proof, seeded_key};
use common::repo::TempRepo;
use common::secrets::{decrypt, encrypt_for_keys, sops_binary, sops_yaml, try_decrypt};
use klavo::Error;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::config::{Group, Klavo, Machine, Person};
use klavo::key::{Salt, derive};
use klavo::ops::{self, Ctx, NewFile, SaveOutcome};
use klavo::prompt::NoPrompt;
#[cfg(unix)]
use klavo::sops::Sops;
use klavo::sops::format::{Format, Metadata, Rules};
use klavo::sops::{LazySops, SopsFailure};
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;
use std::cell::Cell;
use zeroize::Zeroizing;

fn agent_key(k: &ssh_key::PrivateKey) -> AgentKey {
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: k.comment().into(),
    }
}

fn agent_with(keys: Vec<ssh_key::PrivateKey>) -> (Agent, std::sync::Arc<std::sync::Mutex<Calls>>) {
    let fake = FakeAgent::new(keys);
    let calls = fake.calls.clone();
    (
        Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(fake)),
        calls,
    )
}

fn person(name: &str, seed: u8) -> (Person, Identity) {
    let key = seeded_key(seed);
    let (mut a, _) = agent_with(vec![key.clone()]);
    let salt = Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap();
    let derived = derive(&mut a, &agent_key(&key), &salt).unwrap();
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

/// ana (key 1) and the machine ci are in `staging`, which owns
/// `secrets/staging/**`; `legacy/` is unmanaged.
struct Fx {
    repo: TempRepo,
    ana_id: Identity,
    ana: String,
    ci_id: Identity,
    ci: String,
}

impl Fx {
    fn new() -> Fx {
        let (ana, ana_id) = person("ana", 1);
        let ci_id = Identity::generate();
        let fx = Fx {
            repo: TempRepo::new(),
            ana: ana.age.clone(),
            ana_id,
            ci: ci_id.to_public().to_string(),
            ci_id,
        };
        let mut k = Klavo::new();
        k.add_person(ana).unwrap();
        k.add_machine(Machine {
            name: "ci".into(),
            age: fx.ci.clone(),
        })
        .unwrap();
        k.add_group(Group {
            name: "staging".into(),
            paths: vec!["secrets/staging/**".into()],
            members: vec!["ana".into(), "ci".into()],
        })
        .unwrap();
        fx.repo.write(".sops.yaml", &sops_yaml(&k, &["^legacy/"]));
        fx.repo.git(&["add", "-A"]);
        fx.repo.git(&["commit", "-m", "config"]);
        fx
    }

    fn put(&self, path: &str, format: Format, src: &str, rules: &Rules, who: &[&str]) {
        let keys: Vec<String> = who
            .iter()
            .map(|w| match *w {
                "ana" => self.ana.clone(),
                "ci" => self.ci.clone(),
                other => panic!("nobody named {other}"),
            })
            .collect();
        self.repo
            .write(path, &encrypt_for_keys(format, src, rules, &keys));
    }

    fn yaml(&self, path: &str, src: &str) {
        self.put(
            path,
            Format::Yaml,
            src,
            &Rules::sops_default(),
            &["ana", "ci"],
        );
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.repo.path().join(path)).unwrap()
    }

    /// The file decrypted by `sops` with `id`, as text.
    fn plain(&self, path: &str, format: Format, id: &Identity) -> String {
        assert_eq!(Format::from_path(std::path::Path::new(path)), format);
        decrypt(&self.repo.path().join(path), id)
    }

    fn unlock(&self) -> Unlock {
        let (a, _) = agent_with(vec![seeded_key(1)]);
        Unlock::new(vec![a], vec![], vec![], false)
    }

    fn with<T>(&self, f: impl FnOnce(&mut Ctx) -> Result<T, Error>) -> Result<T, Error> {
        self.with_sops(&mut LazySops::ready(common::sops()), f)
    }

    /// Like [`Fx::with`], with the given way to find `sops`.
    fn with_sops<T>(
        &self,
        sops: &mut LazySops,
        f: impl FnOnce(&mut Ctx) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let ws = Workspace::find(self.repo.path()).unwrap();
        let mut unlock = self.unlock();
        let mut prompt = NoPrompt;
        let mut ctx = Ctx {
            ws: &ws,
            unlock: &mut unlock,
            prompt: &mut prompt,
            key: None,
            now: time::OffsetDateTime::UNIX_EPOCH,
            sops,
        };
        f(&mut ctx)
    }

    fn set(&self, path: &str, name: &str, value: &str) -> Result<(), Error> {
        self.with(|ctx| ops::set(ctx, path, name, Zeroizing::new(value.to_string())))
            .map(|_| ())
    }
}

/// Every `ENC[…]` string in a file's text, in order.
fn enc_strings(text: &str) -> Vec<String> {
    text.split("ENC[")
        .skip(1)
        .map(|rest| format!("ENC[{}]", rest.split(']').next().unwrap()))
        .collect()
}

const SRC: &str = "db:\n    password: hunter2\ntoken: abc123\n";

#[test]
fn set_replaces_in_place() {
    let fx = Fx::new();
    fx.yaml(
        "secrets/staging/app.yaml",
        "first: 1\n# the password\ndb_password: oldvalue\nlast: z\n",
    );
    fx.set("secrets/staging/app.yaml", "db_password", "newvalue")
        .unwrap();
    assert_eq!(
        fx.plain("secrets/staging/app.yaml", Format::Yaml, &fx.ana_id),
        "first: 1\n# the password\ndb_password: newvalue\nlast: z\n"
    );
    // ci can still read it.
    assert!(
        fx.plain("secrets/staging/app.yaml", Format::Yaml, &fx.ci_id)
            .contains("newvalue")
    );
}

#[test]
fn set_appends_and_k8s_stringdata() {
    let fx = Fx::new();
    fx.put(
        "secrets/staging/a.env",
        Format::Dotenv,
        "A=1\n",
        &Rules::sops_default(),
        &["ana", "ci"],
    );
    fx.set("secrets/staging/a.env", "B", "two words").unwrap();
    assert_eq!(
        fx.plain("secrets/staging/a.env", Format::Dotenv, &fx.ana_id),
        "A=1\nB=two words\n"
    );

    fx.yaml("secrets/staging/plain.yaml", "a: 1\n");
    fx.set("secrets/staging/plain.yaml", "b", "2").unwrap();
    assert_eq!(
        fx.plain("secrets/staging/plain.yaml", Format::Yaml, &fx.ana_id),
        "a: 1\nb: \"2\"\n"
    );

    fx.yaml(
        "secrets/staging/k8s.yaml",
        "kind: Secret\nmetadata:\n    name: x\nstringData:\n    a: b\n",
    );
    fx.set("secrets/staging/k8s.yaml", "c", "d").unwrap();
    assert_eq!(
        fx.plain("secrets/staging/k8s.yaml", Format::Yaml, &fx.ana_id),
        "kind: Secret\nmetadata:\n    name: x\nstringData:\n    a: b\n    c: d\n"
    );

    fx.yaml(
        "secrets/staging/k8s2.yaml",
        "kind: Secret\nmetadata:\n    name: x\n",
    );
    fx.set("secrets/staging/k8s2.yaml", "c", "d").unwrap();
    assert_eq!(
        fx.plain("secrets/staging/k8s2.yaml", Format::Yaml, &fx.ana_id),
        "kind: Secret\nmetadata:\n    name: x\nstringData:\n    c: d\n"
    );
}

#[test]
fn set_creates_new_file() {
    let fx = Fx::new();
    fx.set("secrets/staging/deep/new.env", "TOKEN", "v1")
        .unwrap();
    for id in [&fx.ana_id, &fx.ci_id] {
        assert_eq!(
            fx.plain("secrets/staging/deep/new.env", Format::Dotenv, id),
            "TOKEN=v1\n"
        );
    }
    fx.set("secrets/staging/new.yaml", "k", "v").unwrap();
    assert_eq!(
        fx.plain("secrets/staging/new.yaml", Format::Yaml, &fx.ana_id),
        "k: v\n"
    );
    fx.set("secrets/staging/new.json", "k", "v").unwrap();
    assert!(
        fx.plain("secrets/staging/new.json", Format::Json, &fx.ana_id)
            .contains("\"k\"")
    );
}

#[test]
fn set_gives_a_new_data_key() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/app.yaml", SRC);
    let before = enc_strings(&fx.read("secrets/staging/app.yaml"));
    fx.set("secrets/staging/app.yaml", "extra", "x").unwrap();
    let after = enc_strings(&fx.read("secrets/staging/app.yaml"));
    assert!(before.iter().all(|b| !after.contains(b)));
}

#[test]
fn set_refuses_out_of_sync() {
    let fx = Fx::new();
    fx.put(
        "secrets/staging/short.yaml",
        Format::Yaml,
        SRC,
        &Rules::sops_default(),
        &["ana"],
    );
    let before = fx.read("secrets/staging/short.yaml");
    let err = fx.set("secrets/staging/short.yaml", "x", "y").unwrap_err();
    assert!(matches!(err, Error::NotInSync { .. }), "{err}");
    let text = err.to_string();
    assert!(text.contains("klavo sync"), "{text}");
    assert!(text.contains("staging"), "{text}");
    assert_eq!(fx.read("secrets/staging/short.yaml"), before);
}

#[test]
fn set_refuses_rules_mismatch() {
    let fx = Fx::new();
    let rules = Rules {
        unencrypted_suffix: Some("_TOKEN".into()),
        ..Rules::default()
    };
    fx.put(
        "secrets/staging/odd.yaml",
        Format::Yaml,
        "a: 1\n",
        &rules,
        &["ana", "ci"],
    );
    let before = fx.read("secrets/staging/odd.yaml");
    let err = fx
        .set("secrets/staging/odd.yaml", "API_TOKEN", "topsecretvalue")
        .unwrap_err();
    assert!(matches!(err, Error::NotInSync { .. }), "{err}");
    let after = fx.read("secrets/staging/odd.yaml");
    assert_eq!(after, before);
    assert!(!after.contains("topsecretvalue"));
}

#[test]
fn set_refuses_files_klavo_does_not_manage() {
    let fx = Fx::new();
    fx.yaml("legacy/old.yaml", SRC);
    fx.yaml("elsewhere/x.yaml", SRC);
    for path in ["legacy/old.yaml", "elsewhere/x.yaml", "elsewhere/new.yaml"] {
        let err = fx.set(path, "k", "v").unwrap_err();
        assert!(matches!(err, Error::NotKlavos { .. }), "{path}: {err}");
    }
    assert!(!fx.repo.path().join("elsewhere/new.yaml").exists());
    let err = fx.set("secrets/staging/notes.txt", "k", "v").unwrap_err();
    assert!(matches!(err, Error::UnsupportedFormat { .. }), "{err}");
    assert!(err.to_string().contains(".yaml"));
    assert!(err.to_string().contains(".ini for `klavo edit`"), "{err}");
    let err = fx
        .set("secrets/staging/../../x.yaml", "k", "v")
        .unwrap_err();
    assert!(matches!(err, Error::NotKlavos { .. }), "{err}");
}

#[test]
fn edit_round_trip() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/app.yaml", SRC);
    let before = enc_strings(&fx.read("secrets/staging/app.yaml"));
    let editing = fx
        .with(|ctx| ops::open(ctx, "secrets/staging/app.yaml"))
        .unwrap();
    assert_eq!(editing.path, "secrets/staging/app.yaml");
    assert_eq!(editing.format, Format::Yaml);
    assert!(!editing.is_new);
    assert_eq!(&*editing.plain, SRC);

    let changed = editing.plain.replace("abc123", "zzz999");
    let out = fx.with(|ctx| ops::save(ctx, &editing, &changed)).unwrap();
    assert_eq!(
        out,
        SaveOutcome::Saved {
            plain: vec![],
            kubernetes_hint: None
        }
    );

    let after = enc_strings(&fx.read("secrets/staging/app.yaml"));
    assert_eq!(before.len(), after.len());
    assert!(before.iter().all(|b| !after.contains(b)));
    assert_eq!(
        fx.plain("secrets/staging/app.yaml", Format::Yaml, &fx.ci_id),
        "db:\n    password: hunter2\ntoken: zzz999\n"
    );
}

#[test]
fn edit_unchanged_writes_nothing() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/app.yaml", SRC);
    let before = fx.read("secrets/staging/app.yaml");
    let editing = fx
        .with(|ctx| ops::open(ctx, "secrets/staging/app.yaml"))
        .unwrap();
    let out = fx
        .with(|ctx| ops::save(ctx, &editing, &editing.plain))
        .unwrap();
    assert_eq!(out, SaveOutcome::Unchanged);
    assert_eq!(fx.read("secrets/staging/app.yaml"), before);
}

#[test]
fn edit_invalid_text() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/app.yaml", SRC);
    let before = fx.read("secrets/staging/app.yaml");
    let editing = fx
        .with(|ctx| ops::open(ctx, "secrets/staging/app.yaml"))
        .unwrap();
    let err = fx
        .with(|ctx| ops::save(ctx, &editing, "a: [\n"))
        .unwrap_err();
    assert!(matches!(err, Error::EditedFileInvalid { .. }), "{err}");
    assert!(!err.to_string().contains("a: ["), "{err}");
    assert_eq!(fx.read("secrets/staging/app.yaml"), before);
}

#[test]
fn edit_new_file() {
    let fx = Fx::new();
    let editing = fx
        .with(|ctx| ops::open(ctx, "secrets/staging/fresh/n.env"))
        .unwrap();
    assert!(editing.is_new);
    assert_eq!(editing.format, Format::Dotenv);
    // Nothing typed: nothing created.
    let out = fx
        .with(|ctx| ops::save(ctx, &editing, &editing.plain))
        .unwrap();
    assert_eq!(out, SaveOutcome::Unchanged);
    assert!(!fx.repo.path().join("secrets/staging/fresh/n.env").exists());
    let out = fx.with(|ctx| ops::save(ctx, &editing, "K=v\n")).unwrap();
    assert_eq!(out, created(&[]));
    assert_eq!(
        fx.plain("secrets/staging/fresh/n.env", Format::Dotenv, &fx.ci_id),
        "K=v\n"
    );
}

#[test]
fn edit_refuses_out_of_sync() {
    let fx = Fx::new();
    fx.put(
        "secrets/staging/short.yaml",
        Format::Yaml,
        SRC,
        &Rules::sops_default(),
        &["ana"],
    );
    let err = fx
        .with(|ctx| ops::open(ctx, "secrets/staging/short.yaml"))
        .unwrap_err();
    assert!(matches!(err, Error::NotInSync { .. }), "{err}");
}

#[test]
fn errors_hold_no_values() {
    let fx = Fx::new();
    let rules = Rules {
        unencrypted_suffix: Some("_TOKEN".into()),
        ..Rules::default()
    };
    fx.put(
        "secrets/staging/odd.yaml",
        Format::Yaml,
        SRC,
        &rules,
        &["ana", "ci"],
    );
    fx.put(
        "secrets/staging/short.yaml",
        Format::Yaml,
        SRC,
        &Rules::sops_default(),
        &["ana"],
    );
    fx.yaml("legacy/old.yaml", SRC);
    fx.yaml("secrets/staging/ok.yaml", SRC);
    let secret = "pa55w0rd-value";
    let mut errors: Vec<Error> = Vec::new();
    for path in [
        "secrets/staging/odd.yaml",
        "secrets/staging/short.yaml",
        "legacy/old.yaml",
        "secrets/staging/x.txt",
    ] {
        errors.push(fx.set(path, "k", secret).unwrap_err());
        errors.push(fx.with(|ctx| ops::open(ctx, path)).unwrap_err());
    }
    let editing = fx
        .with(|ctx| ops::open(ctx, "secrets/staging/ok.yaml"))
        .unwrap();
    errors.push(
        fx.with(|ctx| ops::save(ctx, &editing, &format!("a: [{secret}\n")))
            .unwrap_err(),
    );
    errors.push(
        fx.with(|ctx| ops::save(ctx, &editing, &format!("sops:\n  x: {secret}\n")))
            .unwrap_err(),
    );
    for e in errors {
        let text = e.to_string();
        for value in ["hunter2", "abc123", secret] {
            assert!(!text.contains(value), "{text}");
        }
    }
}

#[test]
fn set_refuses_a_key_the_rules_would_leave_in_plain_text() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/app.yaml", "a: 1\n");
    let before = fx.read("secrets/staging/app.yaml");
    let err = fx
        .set(
            "secrets/staging/app.yaml",
            "FOO_unencrypted",
            "leaked-value",
        )
        .unwrap_err();
    assert!(matches!(err, Error::CantUse { .. }), "{err}");
    assert!(err.to_string().contains("unencrypted"), "{err}");
    assert_eq!(fx.read("secrets/staging/app.yaml"), before);

    // A selector in the group's rule: only `password` keys are encrypted.
    let rules = Rules {
        encrypted_regex: Some("^(password)$".into()),
        ..Rules::default()
    };
    let fx = Fx::new();
    fx.repo.write(
        ".sops.yaml",
        &fx.read(".sops.yaml").replace(
            "    klavo_group: staging\n",
            "    klavo_group: staging\n    encrypted_regex: ^(password)$\n",
        ),
    );
    fx.repo.git(&["add", "-A"]);
    fx.repo.git(&["commit", "-m", "rules"]);
    fx.put(
        "secrets/staging/sel.yaml",
        Format::Yaml,
        "password: x\n",
        &rules,
        &["ana", "ci"],
    );
    let before = fx.read("secrets/staging/sel.yaml");
    let err = fx
        .set("secrets/staging/sel.yaml", "api_key", "leaked-value")
        .unwrap_err();
    assert!(matches!(err, Error::CantUse { .. }), "{err}");
    assert_eq!(fx.read("secrets/staging/sel.yaml"), before);
    fx.set("secrets/staging/sel.yaml", "password", "ok")
        .unwrap();
}

#[test]
fn save_refuses_a_file_that_changed_since_open() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/app.yaml", SRC);
    let editing = fx
        .with(|ctx| ops::open(ctx, "secrets/staging/app.yaml"))
        .unwrap();
    fx.set("secrets/staging/app.yaml", "other", "x").unwrap();
    let during = fx.read("secrets/staging/app.yaml");
    let err = fx
        .with(|ctx| ops::save(ctx, &editing, "token: mine\n"))
        .unwrap_err();
    assert!(matches!(err, Error::CantUse { .. }), "{err}");
    assert!(
        err.to_string().contains("changed while you were editing"),
        "{err}"
    );
    assert_eq!(fx.read("secrets/staging/app.yaml"), during);
}

/// Adds a selector line to the group's rule in `.sops.yaml` and commits.
fn add_selector(fx: &Fx, line: &str) {
    fx.repo.write(
        ".sops.yaml",
        &fx.read(".sops.yaml").replace(
            "    klavo_group: staging\n",
            &format!("    klavo_group: staging\n    {line}\n"),
        ),
    );
    fx.repo.git(&["add", "-A"]);
    fx.repo.git(&["commit", "-m", "rules"]);
}

/// Saves `text` as the new file `path`.
fn save_new(fx: &Fx, path: &str, text: &str) -> Result<SaveOutcome, Error> {
    let editing = fx.with(|ctx| ops::open(ctx, path)).unwrap();
    assert!(editing.is_new);
    fx.with(|ctx| ops::save(ctx, &editing, text))
}

/// What creating a file for `staging` gives back, with `plain` named.
fn created(plain: &[&str]) -> SaveOutcome {
    SaveOutcome::Created {
        file: staging_readers(),
        plain: plain.iter().map(|k| k.to_string()).collect(),
        kubernetes_hint: None,
    }
}

fn staging_readers() -> NewFile {
    NewFile {
        group: "staging".into(),
        members: vec!["ana".into(), "ci".into()],
        personal: false,
    }
}

#[test]
fn set_on_a_new_file_says_who_reads_it() {
    let fx = Fx::new();
    let path = "secrets/staging/new.yaml";
    let first = fx
        .with(|ctx| ops::set(ctx, path, "k", Zeroizing::new("v".into())))
        .unwrap();
    assert_eq!(first.created, Some(staging_readers()));
    assert!(first.plain.is_empty());
    let second = fx
        .with(|ctx| ops::set(ctx, path, "k", Zeroizing::new("w".into())))
        .unwrap();
    assert_eq!(second.created, None);
    assert!(second.plain.is_empty());
}

#[test]
fn edit_of_a_new_file_says_who_reads_it() {
    let fx = Fx::new();
    let out = save_new(&fx, "secrets/staging/new.yaml", "a: 1\n").unwrap();
    assert_eq!(out, created(&[]));
}

#[test]
fn edit_refuses_rules_that_encrypt_nothing() {
    let fx = Fx::new();
    add_selector(&fx, "unencrypted_regex: \"^.*$\"");
    let err = save_new(&fx, "secrets/staging/new.yaml", "password: hunter2-typed\n").unwrap_err();
    match &err {
        Error::RulesEncryptNothing { path, group } => {
            assert_eq!(path, "secrets/staging/new.yaml");
            assert_eq!(group, "staging");
        }
        other => panic!("{other:?}"),
    }
    assert!(!err.to_string().contains("hunter2-typed"), "{err}");
    assert!(!fx.repo.path().join("secrets/staging/new.yaml").exists());
}

#[test]
fn edit_saves_a_kubernetes_secret_under_data_only_rules() {
    let fx = Fx::new();
    add_selector(&fx, "encrypted_regex: \"^(data|stringData)$\"");
    let out = save_new(
        &fx,
        "secrets/staging/k8s.yaml",
        "apiVersion: v1\nkind: Secret\ndata:\n    A: eA==\n",
    )
    .unwrap();
    assert_eq!(out, created(&["apiVersion", "kind"]));
    let text = fx.read("secrets/staging/k8s.yaml");
    assert!(text.contains("kind: Secret"), "{text}");
    let body = &text[..text.find("sops:").unwrap()];
    assert_eq!(body.matches("ENC[").count(), 1, "{text}");
}

#[test]
fn edit_with_only_empty_values_saves() {
    let fx = Fx::new();
    add_selector(&fx, "unencrypted_regex: \"^.*$\"");
    let out = save_new(&fx, "secrets/staging/empty.yaml", "a: ''\n").unwrap();
    assert_eq!(out, created(&[]));
}

#[test]
fn set_checks_comments_the_way_encryption_does() {
    // A matching comment above the key keeps its value in plain text.
    let fx = Fx::new();
    add_selector(&fx, "unencrypted_comment_regex: leaveplain");
    let rules = Rules {
        unencrypted_comment_regex: Some("leaveplain".into()),
        ..Rules::default()
    };
    fx.put(
        "secrets/staging/c.yaml",
        Format::Yaml,
        "# leaveplain\nkey: old\nother: o\n",
        &rules,
        &["ana", "ci"],
    );
    let before = fx.read("secrets/staging/c.yaml");
    let err = fx
        .set("secrets/staging/c.yaml", "key", "leaked-value")
        .unwrap_err();
    assert!(matches!(err, Error::CantUse { .. }), "{err}");
    assert_eq!(fx.read("secrets/staging/c.yaml"), before);
    // A key without the comment is fine.
    fx.set("secrets/staging/c.yaml", "other", "fine").unwrap();
    assert!(!fx.read("secrets/staging/c.yaml").contains("fine"));

    // With `encrypted_comment_regex`, only values under a matching comment are encrypted.
    let fx = Fx::new();
    add_selector(&fx, "encrypted_comment_regex: enc");
    let rules = Rules {
        encrypted_comment_regex: Some("enc".into()),
        ..Rules::default()
    };
    fx.put(
        "secrets/staging/e.yaml",
        Format::Yaml,
        "# enc\nkey: old\nplain: p\n",
        &rules,
        &["ana", "ci"],
    );
    fx.set("secrets/staging/e.yaml", "key", "new-value")
        .unwrap();
    let text = fx.read("secrets/staging/e.yaml");
    assert!(!text.contains("new-value"));
    assert!(
        fx.plain("secrets/staging/e.yaml", Format::Yaml, &fx.ana_id)
            .contains("key: new-value")
    );
    let before = fx.read("secrets/staging/e.yaml");
    let err = fx.set("secrets/staging/e.yaml", "added", "v").unwrap_err();
    assert!(matches!(err, Error::CantUse { .. }), "{err}");
    assert_eq!(fx.read("secrets/staging/e.yaml"), before);
}

/// A plain file in a group: set and edit name the leak and the way out,
/// instead of sending the person to `klavo sync`.
#[test]
fn plaintext_file_in_a_group_is_refused_with_the_way_out() {
    let fx = Fx::new();
    let path = "secrets/staging/plain.yaml";
    fx.repo.write(path, "token: leaked\n");
    let expected = Error::PlaintextInGroup { path: path.into() }.to_string();
    let err = fx.set(path, "token", "new").unwrap_err();
    assert!(matches!(err, Error::PlaintextInGroup { .. }), "{err}");
    let err = fx.with(|ctx| ops::open(ctx, path)).unwrap_err();
    assert!(matches!(err, Error::PlaintextInGroup { .. }), "{err}");
    assert_eq!(err.to_string(), expected);
    assert!(
        expected.contains("klavo set secrets/staging/plain.yaml <KEY>"),
        "{expected}"
    );
    assert!(expected.contains("git history"), "{expected}");
    assert!(!expected.contains("klavo sync"), "{expected}");
    assert!(!expected.contains("leaked"), "{expected}");
}

/// Replaces ana's entry in `.sops.yaml` the way a hand edit would.
fn hand_edit_ana(fx: &Fx, edit: impl FnOnce(&mut Person)) {
    let ws = Workspace::find(fx.repo.path()).unwrap();
    let mut k = ws.load().unwrap().unwrap().klavo().cloned().unwrap();
    edit(&mut k.people[0]);
    fx.repo.write(".sops.yaml", &sops_yaml(&k, &["^legacy/"]));
}

fn swap_ana_age_key(ana: &mut Person) {
    ana.age = Identity::generate().to_public().to_string();
}

fn drop_ana_proof(ana: &mut Person) {
    ana.proof = None;
}

#[test]
fn set_refuses_a_new_file_for_an_unproven_key() {
    for edit in [swap_ana_age_key, drop_ana_proof] {
        let fx = Fx::new();
        hand_edit_ana(&fx, edit);
        let err = fx
            .set("secrets/staging/new.env", "API_KEY", "v")
            .unwrap_err();
        assert!(
            matches!(&err, Error::Unproven { names } if names == &["ana"]),
            "{err}"
        );
        assert!(
            err.to_string()
                .contains("ask ana to run `klavo onboard` on this branch"),
            "{err}"
        );
        assert!(!fx.repo.path().join("secrets/staging/new.env").exists());
    }
}

#[test]
fn edit_refuses_a_new_file_for_an_unproven_key() {
    for edit in [swap_ana_age_key, drop_ana_proof] {
        let fx = Fx::new();
        hand_edit_ana(&fx, edit);
        let err = fx
            .with(|ctx| ops::open(ctx, "secrets/staging/new.env"))
            .unwrap_err();
        assert!(
            matches!(&err, Error::Unproven { names } if names == &["ana"]),
            "{err}"
        );
        assert!(!fx.repo.path().join("secrets/staging/new.env").exists());
    }
}

/// A file that is in sync (the key is as it was, only its proof is gone) is
/// refused too.
#[test]
fn set_and_edit_refuse_an_existing_file_for_an_unproven_key() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/app.yaml", SRC);
    hand_edit_ana(&fx, drop_ana_proof);
    let before = fx.read("secrets/staging/app.yaml");
    let err = fx
        .set("secrets/staging/app.yaml", "token", "x")
        .unwrap_err();
    assert!(matches!(err, Error::Unproven { .. }), "{err}");
    let err = fx
        .with(|ctx| ops::open(ctx, "secrets/staging/app.yaml"))
        .unwrap_err();
    assert!(matches!(err, Error::Unproven { .. }), "{err}");
    assert_eq!(fx.read("secrets/staging/app.yaml"), before);
}

/// Only the people in the file's group count.
#[test]
fn an_unproven_person_outside_the_group_does_not_block_a_write() {
    let fx = Fx::new();
    let (mut ben, _) = person("ben", 2);
    ben.proof = None;
    let ws = Workspace::find(fx.repo.path()).unwrap();
    let mut k = ws.load().unwrap().unwrap().klavo().cloned().unwrap();
    k.add_person(ben).unwrap();
    fx.repo.write(".sops.yaml", &sops_yaml(&k, &["^legacy/"]));
    fx.set("secrets/staging/new.env", "K", "v").unwrap();
}

/// A `LazySops` that records whether it was asked for `sops`, and fails if
/// it was.
fn never_resolved(asked: &Cell<bool>) -> LazySops<'_> {
    LazySops::new(Box::new(move || {
        asked.set(true);
        Err(Error::NothingToDo {
            what: "sops was asked for".into(),
        })
    }))
}

/// The `enc` of every recipient in a file's metadata.
fn data_key_blocks(fx: &Fx, path: &str, format: Format) -> Vec<String> {
    Metadata::read(format, &fx.read(path))
        .unwrap()
        .age
        .into_iter()
        .map(|s| s.enc)
        .collect()
}

#[test]
fn set_rotates_the_data_key() {
    let fx = Fx::new();
    let path = "secrets/staging/app.yaml";
    fx.yaml(path, SRC);
    let keys_before = data_key_blocks(&fx, path, Format::Yaml);
    let values_before = enc_strings(&fx.read(path));
    fx.set(path, "token", "new-token").unwrap();
    let keys_after = data_key_blocks(&fx, path, Format::Yaml);
    let values_after = enc_strings(&fx.read(path));
    assert_eq!(keys_before.len(), 2);
    assert_eq!(keys_after.len(), 2);
    assert!(keys_before.iter().all(|k| !keys_after.contains(k)));
    // A new data key changes every encrypted block, even unchanged values.
    assert_eq!(values_before.len(), values_after.len());
    assert!(values_before.iter().all(|v| !values_after.contains(v)));
    assert_eq!(
        fx.plain(path, Format::Yaml, &fx.ci_id),
        "db:\n    password: hunter2\ntoken: new-token\n"
    );
}

#[test]
fn set_never_downloads_when_refused() {
    let fx = Fx::new();
    fx.repo.write(
        "secrets/staging/kms.yaml",
        &common::secrets::encrypt_with_kms("a: 1\n", &[&fx.ana_id, &fx.ci_id]),
    );
    let asked = Cell::new(false);
    for path in [
        "elsewhere/new.yaml",
        "legacy/old.yaml",
        "secrets/staging/kms.yaml",
    ] {
        let err = fx
            .with_sops(&mut never_resolved(&asked), |ctx| {
                ops::set(ctx, path, "k", Zeroizing::new("v".into()))
            })
            .unwrap_err();
        assert!(matches!(err, Error::NotKlavos { .. }), "{path}: {err}");
        let err = fx
            .with_sops(&mut never_resolved(&asked), |ctx| ops::open(ctx, path))
            .unwrap_err();
        assert!(matches!(err, Error::NotKlavos { .. }), "{path}: {err}");
    }
    assert!(!asked.get(), "sops was resolved for a refused file");
}

#[test]
fn edit_refuses_ini_rules_that_encrypt_only_comments() {
    let fx = Fx::new();
    add_selector(&fx, "unencrypted_regex: \"^[A-Z]+$\"");
    let path = "secrets/staging/new.ini";
    let err = save_new(&fx, path, "[s]\n; a note\nA = 1\nB = 2\n").unwrap_err();
    match &err {
        Error::RulesEncryptNothing { path: p, group } => {
            assert_eq!(p, path);
            assert_eq!(group, "staging");
        }
        other => panic!("{other:?}"),
    }
    assert!(!fx.repo.path().join(path).exists());
}

#[test]
fn edit_saves_ini_through_sops() {
    let fx = Fx::new();
    let path = "secrets/staging/app.ini";
    fx.put(
        path,
        Format::Ini,
        "A = 1\n\n[db]\npassword = hunter2\n",
        &Rules::sops_default(),
        &["ana", "ci"],
    );
    let editing = fx.with(|ctx| ops::open(ctx, path)).unwrap();
    assert_eq!(editing.format, Format::Ini);
    assert!(editing.plain.contains("A = 1"), "the INI text");
    let changed = editing.plain.replace("A = 1", "A = 2");
    let out = fx.with(|ctx| ops::save(ctx, &editing, &changed)).unwrap();
    assert_eq!(
        out,
        SaveOutcome::Saved {
            plain: vec![],
            kubernetes_hint: None
        }
    );
    let plain = fx.plain(path, Format::Ini, &fx.ci_id);
    assert!(plain.contains("A = 2"), "the saved INI text");
    assert!(plain.contains("password = hunter2"), "the saved INI text");
    assert!(!fx.read(path).contains("hunter2"));
}

#[test]
fn edit_of_invalid_ini_says_so_without_the_text() {
    let fx = Fx::new();
    let path = "secrets/staging/app.ini";
    fx.put(
        path,
        Format::Ini,
        "A = 1\n",
        &Rules::sops_default(),
        &["ana", "ci"],
    );
    let before = fx.read(path);
    let editing = fx.with(|ctx| ops::open(ctx, path)).unwrap();
    let err = fx
        .with(|ctx| ops::save(ctx, &editing, "this line leaks-a-value\n"))
        .unwrap_err();
    assert!(matches!(err, Error::EditedFileInvalid { .. }), "{err}");
    assert!(err.to_string().contains("INI"), "{err}");
    assert!(!err.to_string().contains("leaks-a-value"), "{err}");
    assert_eq!(fx.read(path), before);
}

#[test]
fn set_refuses_ini_and_points_to_edit() {
    let fx = Fx::new();
    let asked = Cell::new(false);
    let err = fx
        .with_sops(&mut never_resolved(&asked), |ctx| {
            ops::set(
                ctx,
                "secrets/staging/app.ini",
                "A",
                Zeroizing::new("1".into()),
            )
        })
        .unwrap_err();
    assert!(matches!(err, Error::CantUse { .. }), "{err}");
    assert!(err.to_string().contains("klavo edit"), "{err}");
    assert!(!asked.get());
}

#[test]
fn edit_refuses_binary_with_the_sops_hint() {
    let fx = Fx::new();
    let path = "secrets/staging/tls.key";
    fx.repo.write(
        path,
        &sops_binary("key\n", &[fx.ana.clone(), fx.ci.clone()]),
    );
    let asked = Cell::new(false);
    let err = fx
        .with_sops(&mut never_resolved(&asked), |ctx| ops::open(ctx, path))
        .unwrap_err();
    assert!(matches!(err, Error::CantUse { .. }), "{err}");
    let text = err.to_string();
    assert!(
        text.contains("binary sops files can't be edited as text"),
        "{text}"
    );
    assert!(
        text.contains("edit it with `sops edit secrets/staging/tls.key` and an age key file"),
        "{text}"
    );
    assert!(text.contains("YAML, JSON or dotenv file"), "{text}");
    assert!(!text.contains("your own key"), "{text}");
    assert!(!asked.get());
}

#[test]
fn tampered_file_says_restore_with_git() {
    let fx = Fx::new();
    let path = "secrets/staging/app.yaml";
    fx.yaml(path, SRC);
    let text = fx.read(path);
    // Change one character of the first encrypted value.
    let at = text.find("data:").unwrap() + "data:".len();
    let old = &text[at..at + 1];
    let new = if old == "A" { "B" } else { "A" };
    let tampered = format!("{}{new}{}", &text[..at], &text[at + 1..]);
    fx.repo.write(path, &tampered);
    let err = fx.set(path, "token", "x").unwrap_err();
    assert!(matches!(err, Error::CantUse { .. }), "{err}");
    let shown = err.to_string();
    assert!(
        shown.contains("it was changed without its key, so sops refuses it"),
        "{shown}"
    );
    assert!(
        shown.contains("restore it with `git checkout -- secrets/staging/app.yaml`"),
        "{shown}"
    );
    assert_eq!(fx.read(path), tampered);
}

const SENTINEL: &str = "SENTINEL-VALUE-42";

/// A `sops` that prints `stderr` and fails, as sops does when it quotes
/// the plaintext it was given.
#[cfg(unix)]
fn failing_sops(dir: &std::path::Path, stderr: &str) -> Sops {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(format!("sops-{}", stderr.len()));
    std::fs::write(&path, format!("#!/bin/sh\necho '{stderr}' >&2\nexit 1\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    Sops::at(path)
}

/// What sops says on stderr: some messages quote the plaintext.
#[cfg(unix)]
fn sops_messages() -> [String; 2] {
    [
        format!("could not do it: {SENTINEL}"),
        format!("Error unmarshalling file: key-value delimiter not found: {SENTINEL}"),
    ]
}

#[cfg(unix)]
const ENCRYPT_FAILED: &str = "run the command again; if it keeps failing, report it at https://github.com/rustware/klavo/issues";

#[cfg(unix)]
#[test]
fn a_failing_sops_says_run_again_and_where_to_report() {
    let fx = Fx::new();
    let dir = tempfile::tempdir().unwrap();
    for message in sops_messages() {
        let err = fx
            .with_sops(
                &mut LazySops::ready(failing_sops(dir.path(), &message)),
                |ctx| {
                    ops::set(
                        ctx,
                        "secrets/staging/new.env",
                        "K",
                        Zeroizing::new("v".into()),
                    )
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::CantUse { .. }), "{err}");
        let shown = err.to_string();
        assert!(
            shown.contains(&format!(
                "sops couldn't encrypt it as dotenv (exit status 1): {ENCRYPT_FAILED}"
            )),
            "{shown}"
        );
        assert!(!shown.contains(SENTINEL), "{shown}");
        assert!(!shown.contains("klavo edit"), "{shown}");
        assert!(!fx.repo.path().join("secrets/staging/new.env").exists());
    }
}

#[cfg(unix)]
#[test]
fn a_failing_sops_never_shows_its_message_when_saving() {
    let fx = Fx::new();
    let path = "secrets/staging/app.ini";
    fx.put(
        path,
        Format::Ini,
        "A = 1\n",
        &Rules::sops_default(),
        &["ana", "ci"],
    );
    let before = fx.read(path);
    let editing = fx.with(|ctx| ops::open(ctx, path)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let [other, unreadable] = sops_messages();
    let save = |message: &str| {
        fx.with_sops(
            &mut LazySops::ready(failing_sops(dir.path(), message)),
            |ctx| ops::save(ctx, &editing, "A = 2\n"),
        )
        .unwrap_err()
    };
    let err = save(&other);
    assert!(matches!(err, Error::CantUse { .. }), "{err}");
    let shown = err.to_string();
    assert!(
        shown.contains(&format!(
            "sops couldn't encrypt it as ini (exit status 1): {ENCRYPT_FAILED}"
        )),
        "{shown}"
    );
    assert!(!shown.contains(SENTINEL), "{shown}");
    // sops couldn't read the text: the edit-again loop takes over.
    let err = save(&unreadable);
    assert!(matches!(err, Error::EditedFileInvalid { .. }), "{err}");
    assert!(!err.to_string().contains(SENTINEL), "{err}");
    assert_eq!(fx.read(path), before);
}

/// On first use `sops` may have to be downloaded: that happens, and can
/// fail, before anyone types a secret into the editor.
#[test]
fn edit_resolves_sops_before_the_editor_opens() {
    let fx = Fx::new();
    let asked = Cell::new(false);
    let err = fx
        .with_sops(&mut never_resolved(&asked), |ctx| {
            ops::open(ctx, "secrets/staging/brand-new.env")
        })
        .unwrap_err();
    assert!(asked.get());
    assert!(err.to_string().contains("sops was asked for"), "{err}");
}

#[test]
fn someone_outside_the_file_is_told_to_ask_for_access() {
    let fx = Fx::new();
    let path = "secrets/staging/app.yaml";
    fx.yaml(path, SRC);
    // The file is in sync, but the only key at hand is a stranger's.
    let ws = Workspace::find(fx.repo.path()).unwrap();
    let mut unlock = Unlock::new(vec![], vec![], vec![Identity::generate()], true);
    let mut prompt = NoPrompt;
    let mut ctx = Ctx {
        ws: &ws,
        unlock: &mut unlock,
        prompt: &mut prompt,
        key: None,
        now: time::OffsetDateTime::UNIX_EPOCH,
        sops: &mut LazySops::ready(common::sops()),
    };
    let err = ops::set(&mut ctx, path, "token", Zeroizing::new("x".into())).unwrap_err();
    let shown = err.to_string();
    assert!(
        shown.contains("none of your keys is one of its recipients"),
        "{shown}"
    );
    assert!(
        matches!(
            try_decrypt(&fx.repo.path().join(path), &Identity::generate()),
            Err(SopsFailure::NotARecipient)
        ),
        "a stranger's key"
    );
}

/// sops quotes the plaintext when a value's type tag was changed: neither
/// `set` nor `edit` may show it, and both say the file was changed.
#[test]
fn a_changed_type_tag_never_shows_the_value() {
    let fx = Fx::new();
    let path = "secrets/staging/app.yaml";
    fx.yaml(path, &format!("token: {SENTINEL}\nother: x\n"));
    let retyped = common::secrets::retyped(&fx.read(path), "token");
    fx.repo.write(path, &retyped);
    let set = fx.set(path, "other", "y").unwrap_err();
    let open = fx.with(|ctx| ops::open(ctx, path)).unwrap_err();
    for err in [set, open] {
        let shown = err.to_string();
        assert!(!shown.contains(SENTINEL), "{shown}");
        assert!(
            shown.contains("it was changed without its key, so sops refuses it"),
            "{shown}"
        );
        assert!(
            shown.contains("`git checkout -- secrets/staging/app.yaml`"),
            "{shown}"
        );
    }
    assert_eq!(fx.read(path), retyped);
}

/// `sops` may have to be downloaded first: that happens, and can fail,
/// before anyone is asked to approve a signature.
#[test]
fn set_resolves_sops_before_asking_for_keys() {
    let fx = Fx::new();
    let path = "secrets/staging/app.yaml";
    fx.yaml(path, SRC);
    let ws = Workspace::find(fx.repo.path()).unwrap();
    let (agent, calls) = agent_with(vec![seeded_key(1)]);
    let mut unlock = Unlock::new(vec![agent], vec![], vec![], false);
    let mut prompt = NoPrompt;
    let asked = Cell::new(false);
    let mut ctx = Ctx {
        ws: &ws,
        unlock: &mut unlock,
        prompt: &mut prompt,
        key: None,
        now: time::OffsetDateTime::UNIX_EPOCH,
        sops: &mut never_resolved(&asked),
    };
    let err = ops::set(&mut ctx, path, "token", Zeroizing::new("x".into())).unwrap_err();
    assert!(err.to_string().contains("sops was asked for"), "{err}");
    assert!(asked.get());
    assert_eq!(calls.lock().unwrap().sign, 0);
}

/// sops won't encrypt INI text that has a `[sops]` section: the edit-again
/// loop gets a reason it can show, and nothing is written.
#[test]
fn edit_of_ini_with_a_sops_section_says_to_remove_it() {
    let fx = Fx::new();
    let path = "secrets/staging/app.ini";
    fx.put(
        path,
        Format::Ini,
        "A = 1\n",
        &Rules::sops_default(),
        &["ana", "ci"],
    );
    let before = fx.read(path);
    let editing = fx.with(|ctx| ops::open(ctx, path)).unwrap();
    let err = fx
        .with(|ctx| ops::save(ctx, &editing, "A = 2\n\n[sops]\nversion = leaks-a-value\n"))
        .unwrap_err();
    assert!(matches!(err, Error::EditedFileInvalid { .. }), "{err}");
    let shown = err.to_string();
    assert!(shown.contains("remove the `[sops]` section"), "{shown}");
    assert!(!shown.contains("leaks-a-value"), "{shown}");
    assert_eq!(fx.read(path), before);
}

#[cfg(unix)]
#[test]
fn set_refuses_a_new_file_through_a_linked_directory() {
    let fx = Fx::new();
    let outside = tempfile::tempdir().unwrap();
    let staging = fx.repo.path().join("secrets/staging");
    std::fs::create_dir_all(&staging).unwrap();
    std::os::unix::fs::symlink(outside.path(), staging.join("ext")).unwrap();

    let err = fx
        .set("secrets/staging/ext/new.yaml", "token", "x")
        .unwrap_err();
    assert!(matches!(err, Error::Linked { .. }), "{err}");
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
}

/// Edits `path` (an existing file) to `text`.
fn edit_to(fx: &Fx, path: &str, text: &str) -> SaveOutcome {
    let editing = fx.with(|ctx| ops::open(ctx, path)).unwrap();
    fx.with(|ctx| ops::save(ctx, &editing, text)).unwrap()
}

fn saved(plain: &[&str]) -> SaveOutcome {
    SaveOutcome::Saved {
        plain: plain.iter().map(|k| k.to_string()).collect(),
        kubernetes_hint: None,
    }
}

#[test]
fn edit_names_keys_the_rules_leave_plain() {
    let fx = Fx::new();
    add_selector(&fx, "encrypted_regex: ^api_key$");
    let out = save_new(
        &fx,
        "secrets/staging/new.yaml",
        "api_key: abc\npassword: hunter2-typed\n",
    )
    .unwrap();
    assert_eq!(out, created(&["password"]));
}

#[test]
fn edit_of_a_secret_under_data_rules_names_nothing_when_only_data_changes() {
    let fx = Fx::new();
    add_selector(&fx, "encrypted_regex: \"^(data|stringData)$\"");
    let path = "secrets/staging/k8s.yaml";
    let rules = Rules {
        encrypted_regex: Some("^(data|stringData)$".into()),
        ..Rules::default()
    };
    fx.put(
        path,
        Format::Yaml,
        "apiVersion: v1\nkind: Secret\nmetadata:\n    name: s\ndata:\n    A: eA==\n",
        &rules,
        &["ana", "ci"],
    );
    let out = edit_to(
        &fx,
        path,
        "apiVersion: v1\nkind: Secret\nmetadata:\n    name: s\ndata:\n    A: eQ==\n",
    );
    assert_eq!(out, saved(&[]));
}

#[test]
fn a_new_kubernetes_secret_names_its_plain_fields() {
    let fx = Fx::new();
    add_selector(&fx, "encrypted_regex: \"^(data|stringData)$\"");
    let out = save_new(
        &fx,
        "secrets/staging/k8s.yaml",
        "apiVersion: v1\nkind: Secret\nmetadata:\n    name: s\ndata:\n    A: eA==\n",
    )
    .unwrap();
    assert_eq!(out, created(&["apiVersion", "kind", "metadata.name"]));
}

#[test]
fn unchanged_plain_keys_are_not_named() {
    let fx = Fx::new();
    add_selector(&fx, "encrypted_regex: ^api_key$");
    let path = "secrets/staging/app.yaml";
    let rules = Rules {
        encrypted_regex: Some("^api_key$".into()),
        ..Rules::default()
    };
    fx.put(
        path,
        Format::Yaml,
        "api_key: a\nname: old\nhosts:\n    - one\n",
        &rules,
        &["ana", "ci"],
    );
    // `api_key` is encrypted and `name` is untouched; `hosts.1` is new.
    let out = edit_to(
        &fx,
        path,
        "api_key: b\nname: old\nhosts:\n    - one\n    - two\nextra: 1\n",
    );
    assert_eq!(out, saved(&["hosts.1", "extra"]));
    // Changing a plain value names it.
    let out = edit_to(
        &fx,
        path,
        "api_key: b\nname: new\nhosts:\n    - one\n    - two\nextra: 1\n",
    );
    assert_eq!(out, saved(&["name"]));
}

#[test]
fn plain_dotenv_keys_are_named_by_their_variable() {
    let fx = Fx::new();
    add_selector(&fx, "unencrypted_regex: \"^[A-Z]+$\"");
    let out = save_new(&fx, "secrets/staging/a.env", "TOKEN=x\nlower=y\nEMPTY=\n").unwrap();
    assert_eq!(out, created(&["TOKEN"]));
}

#[test]
fn repeated_dotenv_keys_are_matched_occurrence_by_occurrence() {
    let fx = Fx::new();
    add_selector(&fx, "unencrypted_comment_regex: leaveplain");
    let path = "secrets/staging/dup.env";
    // The comment keeps the second `A` in plain text.
    let out = save_new(&fx, path, "A=s1\n# leaveplain\nA=s2\n").unwrap();
    assert_eq!(out, created(&["A"]));
    // Only the second `A` changes, and it stays plain.
    let rules = Rules {
        unencrypted_comment_regex: Some("leaveplain".into()),
        ..Rules::default()
    };
    fx.put(
        "secrets/staging/dup2.env",
        Format::Dotenv,
        "A=v\n# leaveplain\nA=w\n",
        &rules,
        &["ana", "ci"],
    );
    let out = edit_to(&fx, "secrets/staging/dup2.env", "A=v\n# leaveplain\nA=v\n");
    assert_eq!(out, saved(&["A"]));
}
