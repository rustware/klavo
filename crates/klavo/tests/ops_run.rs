mod common;

use age::x25519::Identity;
use common::child::{child_command, sha256_hex};
use common::fake_agent::{Calls, FakeAgent, proof, seeded_key};
use common::repo::TempRepo;
use common::secrets::{decrypt, encrypt_for_keys, sops_yaml, with_forged_comment};
use klavo::Error;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::config::{Group, Klavo, Machine, Person};
use klavo::key::{Salt, derive};
use klavo::ops::Ctx;
use klavo::ops::run::{self, Env};
use klavo::prompt::NoPrompt;
use klavo::sops::LazySops;
use klavo::sops::format::{Format, PlainDoc, Rules, SopsFile};
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;
use std::cell::Cell;
use zeroize::Zeroizing;

/// The test binary re-invoked by `spawn_scrubs_and_exits`.
#[test]
fn child_helper() {
    common::child::child_helper();
}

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

/// ana (key 1), ben (key 2) and machine ci. `staging` = ana + ben + ci;
/// `prod` = ci only. Files are encrypted by `put` for the keys it is given.
struct Fx {
    repo: TempRepo,
    ana: String,
    ben: String,
    ci: String,
    ci_id: Identity,
}

impl Fx {
    fn new() -> Fx {
        let (ana, _) = person("ana", 1);
        let (ben, _) = person("ben", 2);
        let ci_id = Identity::generate();
        let ci = ci_id.to_public().to_string();
        let fx = Fx {
            repo: TempRepo::new(),
            ana: ana.age.clone(),
            ben: ben.age.clone(),
            ci: ci.clone(),
            ci_id,
        };
        let mut k = Klavo::new();
        k.add_person(ana).unwrap();
        k.add_person(ben).unwrap();
        k.add_machine(Machine {
            name: "ci".into(),
            age: ci,
        })
        .unwrap();
        for (name, path, members) in [
            ("staging", "secrets/staging/**", vec!["ana", "ben", "ci"]),
            ("prod", "secrets/prod/**", vec!["ci"]),
            ("ops", "secrets/ops/**", vec!["ana", "ci"]),
        ] {
            k.add_group(Group {
                name: name.into(),
                paths: vec![path.into()],
                members: members.into_iter().map(String::from).collect(),
            })
            .unwrap();
        }
        fx.repo.write(".sops.yaml", &sops_yaml(&k, &[]));
        fx.repo.git(&["add", "-A"]);
        fx.repo.git(&["commit", "-m", "config"]);
        fx
    }

    fn put(&self, path: &str, format: Format, src: &str, who: &[&str]) {
        let keys: Vec<String> = who
            .iter()
            .map(|w| match *w {
                "ana" => self.ana.clone(),
                "ben" => self.ben.clone(),
                "ci" => self.ci.clone(),
                other => panic!("nobody named {other}"),
            })
            .collect();
        self.repo.write(
            path,
            &encrypt_for_keys(format, src, &Rules::sops_default(), &keys),
        );
    }

    fn yaml(&self, path: &str, src: &str) {
        self.put(path, Format::Yaml, src, &["ana", "ben", "ci"]);
    }

    /// Runs `env_for` as the person whose SSH key has this seed.
    fn env_as(&self, seed: u8, groups: &[&str]) -> Result<Env, Error> {
        self.env_with(seed, groups, &mut LazySops::ready(common::sops()))
    }

    /// Like [`Fx::env_as`], with the given way to find `sops`.
    fn env_with(&self, seed: u8, groups: &[&str], sops: &mut LazySops) -> Result<Env, Error> {
        let ws = Workspace::find(self.repo.path()).unwrap();
        let (a, _) = agent_with(vec![seeded_key(seed)]);
        let mut unlock = Unlock::new(vec![a], vec![], vec![], false);
        let mut prompt = NoPrompt;
        let mut ctx = Ctx {
            ws: &ws,
            unlock: &mut unlock,
            prompt: &mut prompt,
            key: None,
            now: time::OffsetDateTime::UNIX_EPOCH,
            sops,
        };
        let groups: Vec<String> = groups.iter().map(|g| g.to_string()).collect();
        run::env_for(&mut ctx, &groups)
    }

    fn env(&self, groups: &[&str]) -> Result<Env, Error> {
        self.env_as(1, groups)
    }
}

fn var<'a>(env: &'a Env, name: &str) -> Option<&'a str> {
    env.vars
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn doc(format: Format, src: &str) -> PlainDoc {
    PlainDoc::parse(format, src).unwrap()
}

fn values(format: Format, src: &str) -> (Vec<(String, Zeroizing<String>)>, Vec<String>) {
    run::values_of(&doc(format, src), "f").unwrap()
}

fn get<'a>(vars: &'a [(String, Zeroizing<String>)], name: &str) -> &'a str {
    vars.iter().find(|(n, _)| n == name).unwrap().1.as_str()
}

#[test]
fn dotenv_values() {
    let (vars, _) = values(
        Format::Dotenv,
        "A=\"x y\"\nB='$z'\nC=plain  \nD=\"l1\\nl2\"\n",
    );
    assert_eq!(get(&vars, "A"), "x y");
    assert_eq!(get(&vars, "B"), "$z");
    assert_eq!(get(&vars, "C"), "plain");
    assert_eq!(get(&vars, "D"), "l1\nl2");
}

#[test]
fn flat_yaml_and_k8s() {
    let (vars, notes) = values(Format::Yaml, "port: 5432\ndebug: true\nnested:\n    a: 1\n");
    assert_eq!(get(&vars, "port"), "5432");
    assert_eq!(get(&vars, "debug"), "true");
    assert_eq!(vars.len(), 2);
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("nested"));

    let (vars, _) = values(
        Format::Yaml,
        "apiVersion: v1\nkind: Secret\ndata:\n    T: aGk=\nstringData:\n    S: s\n",
    );
    assert_eq!(get(&vars, "T"), "hi");
    assert_eq!(get(&vars, "S"), "s");
    assert_eq!(vars.len(), 2);

    // 0xff 0xfe is not UTF-8.
    let (vars, notes) = values(Format::Yaml, "kind: Secret\ndata:\n    BIN: //4=\n");
    assert!(vars.is_empty());
    assert!(notes.iter().any(|n| n.contains("BIN")));
}

#[test]
fn denied_names() {
    for name in [
        "path",
        "Ld_Preload",
        "HTTPS_PROXY",
        "node_options",
        "SOPS_AGE_KEY",
        "KLAVO_AGE_KEY",
        "BASH_FUNC_x",
        "bash_env",
        "PYTHONWARNINGS",
        "BROWSER",
        "LUA_INIT_5_4",
        "ZDOTDIR",
        "PS1",
        "PERL5DB",
        "JDK_JAVA_OPTIONS",
        "XDG_DATA_DIRS",
        "GIT_SSH_COMMAND",
        "PROMPT_COMMAND",
        "KUBECONFIG",
        "DOCKER_CONFIG",
        "AWS_CONFIG_FILE",
        "MAKEFILES",
        "MAKEFLAGS",
        "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_BUILD_RUSTC",
        "NPM_CONFIG_NODE_OPTIONS",
        "YARN_YARN_PATH",
        "BUNDLE_GEMFILE",
    ] {
        assert!(run::denied(name), "{name}");
    }
    for name in [
        "DATABASE_URL",
        "PATHS",
        "MY_LD_X",
        "DOCKER_PASSWORD",
        "CARGO_REGISTRY_TOKEN",
        "GEM_HOST_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "RUBYGEMS_API_KEY",
        "DOCKER_HOST",
    ] {
        assert!(!run::denied(name), "{name}");
    }
}

#[test]
fn usable_names() {
    for name in ["A", "_x", "DB_URL2"] {
        assert!(run::usable_name(name), "{name}");
    }
    for name in [
        "",
        "1A",
        "tls.crt",
        "my-key",
        "BASH_FUNC_ls%%",
        "A=B",
        "é",
        ".dockerconfigjson",
    ] {
        assert!(!run::usable_name(name), "{name}");
    }
}

#[test]
fn denied_name_stops_run() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/a.yaml", "NODE_OPTIONS: supersecretvalue\n");
    let err = fx.env(&[]).unwrap_err();
    assert!(matches!(&err, Error::DeniedName { name, .. } if name == "NODE_OPTIONS"));
    let msg = err.to_string();
    assert!(msg.contains("secrets/staging/a.yaml"));
    assert!(!msg.contains("supersecretvalue"));
}

#[test]
fn conflict_names_both_files() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/a.yaml", "TOKEN: valueone\n");
    fx.yaml("secrets/staging/b.yaml", "TOKEN: valuetwo\n");
    let err = fx.env(&[]).unwrap_err();
    let Error::NameConflict { name, files } = &err else {
        panic!("{err:?}");
    };
    assert_eq!(name, "TOKEN");
    let mut got = [files.0.clone(), files.1.clone()];
    got.sort();
    assert_eq!(got, ["secrets/staging/a.yaml", "secrets/staging/b.yaml"]);
    let msg = err.to_string();
    assert!(!msg.contains("valueone") && !msg.contains("valuetwo"));
}

#[test]
fn unusable_names_are_skipped_with_a_note() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/a.yaml", "\"A=B\": sekrit1\nOK: v\n");
    let env = fx.env(&[]).unwrap();
    assert_eq!(var(&env, "OK"), Some("v"));
    assert_eq!(var(&env, "A=B"), None);
    let expected = "`A=B` in `secrets/staging/a.yaml` isn't a valid variable name (letters, digits and `_`, not starting with a digit), so it was skipped";
    assert_eq!(env.notes.iter().filter(|n| *n == expected).count(), 1);
    assert!(env.notes.iter().all(|n| !n.contains("sekrit1")));

    let (vars, notes) = run::values_of(&doc(Format::Yaml, "\"\": x\n"), "f").unwrap();
    assert!(vars.is_empty());
    assert_eq!(notes.len(), 1);
    assert!(notes[0].starts_with("`` in `f`"), "{notes:?}");

    let value_err = run::values_of(&doc(Format::Yaml, "K: \"a\\0b\"\n"), "f").unwrap_err();
    assert!(matches!(&value_err, Error::BadEnvValue { name, .. } if name == "K"));
}

#[test]
fn bash_function_names_never_reach_the_child() {
    let (vars, notes) = run::values_of(
        &doc(Format::Yaml, "\"BASH_FUNC_ls%%\": \"() { echo pwned; }\"\n"),
        "f",
    )
    .unwrap();
    assert!(vars.is_empty());
    assert!(
        notes.iter().any(|n| n.contains("BASH_FUNC_ls%%")),
        "{notes:?}"
    );
}

#[test]
fn kubernetes_keys_that_arent_names_are_skipped_with_a_note() {
    let (vars, notes) = run::values_of(
        &doc(
            Format::Yaml,
            "kind: Secret\ndata:\n    tls.crt: aGk=\n    TOKEN: aGk=\n",
        ),
        "f",
    )
    .unwrap();
    assert_eq!(vars.len(), 1);
    assert_eq!((vars[0].0.as_str(), vars[0].1.as_str()), ("TOKEN", "hi"));
    assert!(notes.iter().any(|n| n.contains("tls.crt")), "{notes:?}");
}

#[test]
fn groups_narrow() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/a.yaml", "S: staging\n");
    fx.put("secrets/prod/a.yaml", Format::Yaml, "P: prod\n", &["ci"]);

    // ana is not in prod, so prod's file is never read.
    fx.put(
        "secrets/ops/a.yaml",
        Format::Yaml,
        "O: ops\n",
        &["ana", "ci"],
    );
    let env = fx.env(&[]).unwrap();
    assert_eq!(var(&env, "S"), Some("staging"));
    assert_eq!(var(&env, "O"), Some("ops"));
    assert_eq!(var(&env, "P"), None);

    let env = fx.env(&["staging"]).unwrap();
    assert_eq!(var(&env, "S"), Some("staging"));
    assert_eq!(var(&env, "O"), None);
    assert_eq!(env.vars.len(), 1);

    let err = fx.env(&["prod"]).unwrap_err();
    assert!(matches!(&err, Error::NotAMemberOf { group } if group == "prod"));
}

#[test]
fn needs_sync_message() {
    let fx = Fx::new();
    // ben was added to staging, but the file is still encrypted for ana and ci.
    fx.put(
        "secrets/staging/a.yaml",
        Format::Yaml,
        "S: staging\n",
        &["ana", "ci"],
    );
    let err = fx.env_as(2, &[]).unwrap_err();
    let Error::NeedsSyncForRun { path, group, you } = &err else {
        panic!("{err:?}");
    };
    assert_eq!(
        err.to_string(),
        format!(
            "{you} can't decrypt `{path}` yet: they were added to *{group}* but the file hasn't been re-encrypted. Someone in *{group}* needs to run `klavo sync`."
        )
    );
    assert_eq!(
        (path.as_str(), group.as_str(), you.as_str()),
        ("secrets/staging/a.yaml", "staging", "ben")
    );
}

#[test]
fn needs_sync_but_decryptable_is_used_with_a_note() {
    let fx = Fx::new();
    // ana can read it, but it lacks ben (a member).
    fx.put(
        "secrets/staging/a.yaml",
        Format::Yaml,
        "S: staging\n",
        &["ana", "ci"],
    );
    let env = fx.env(&[]).unwrap();
    assert_eq!(var(&env, "S"), Some("staging"));
    let note = env
        .notes
        .iter()
        .find(|n| n.contains("secrets/staging/a.yaml"))
        .expect("a note names the file");
    assert!(note.contains("klavo sync"));
    assert!(!note.contains("staging\n"));
}

#[test]
fn plaintext_and_unreadable_stop_run() {
    let fx = Fx::new();
    fx.repo.write("secrets/staging/plain.yaml", "S: leakme\n");
    let err = fx.env(&[]).unwrap_err();
    assert!(err.to_string().contains("secrets/staging/plain.yaml"));
    assert!(!err.to_string().contains("leakme"));
    std::fs::remove_file(fx.repo.path().join("secrets/staging/plain.yaml")).unwrap();

    fx.repo.write("secrets/staging/bad.yaml", "key: [leakme\n");
    let err = fx.env(&[]).unwrap_err();
    assert!(err.to_string().contains("secrets/staging/bad.yaml"));
    assert!(!err.to_string().contains("leakme"));
}

#[test]
fn non_age_skipped_with_note_and_unknown_recipients_used() {
    let fx = Fx::new();
    fx.repo.write(
        "secrets/staging/kms.yaml",
        &common::secrets::encrypt_with_kms("K: v\n", &[&Identity::generate()]),
    );
    let stranger = Identity::generate().to_public().to_string();
    let keys = vec![fx.ana.clone(), fx.ben.clone(), fx.ci.clone(), stranger];
    fx.repo.write(
        "secrets/staging/extra.yaml",
        &encrypt_for_keys(Format::Yaml, "X: used\n", &Rules::sops_default(), &keys),
    );
    let env = fx.env(&[]).unwrap();
    assert_eq!(var(&env, "X"), Some("used"));
    assert_eq!(var(&env, "K"), None);
    assert!(env.notes.iter().any(|n| n.contains("kms.yaml")));
}

#[test]
fn spawn_scrubs_and_exits() {
    let out = std::env::temp_dir().join(format!("kt-child-{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&out);
    // Removes the variables again, even if an assertion fails.
    struct Scrub;
    impl Drop for Scrub {
        fn drop(&mut self) {
            for name in ["KLAVO_AGE_KEY", "SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE"] {
                // SAFETY: no other test in this binary reads these names.
                unsafe { std::env::remove_var(name) };
            }
        }
    }
    let _scrub = Scrub;
    for name in ["KLAVO_AGE_KEY", "SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE"] {
        // SAFETY: no other test in this binary reads these names.
        unsafe { std::env::set_var(name, "not-a-real-key") };
    }
    let secret = "s3cret value";
    let z = |s: &str| Zeroizing::new(s.to_string());
    let env = Env {
        vars: vec![
            ("KLAVO_TEST_CHILD".into(), z("1")),
            ("KLAVO_TEST_CHILD_VAR".into(), z("DB_PASSWORD")),
            ("KLAVO_TEST_CHILD_OUT".into(), z(out.to_str().unwrap())),
            ("DB_PASSWORD".into(), z(secret)),
        ],
        notes: vec![],
    };
    let code = run::spawn(&child_command(), env).unwrap();
    assert_eq!(code, 7);
    let report = std::fs::read_to_string(&out).unwrap();
    assert!(report.contains("KLAVO_AGE_KEY=unset"), "{report}");
    assert!(report.contains("SOPS_AGE_KEY=unset"), "{report}");
    assert!(report.contains("SOPS_AGE_KEY_FILE=unset"), "{report}");
    assert!(
        report.contains(&format!("VAR_SHA256={}", sha256_hex(secret))),
        "{report}"
    );
    let _ = std::fs::remove_file(&out);
}

#[test]
fn spawn_missing_command() {
    let env = Env {
        vars: vec![],
        notes: vec![],
    };
    let err = run::spawn(&["klavo-no-such-command-xyz".into()], env).unwrap_err();
    assert!(matches!(&err, Error::CommandNotFound { cmd } if cmd == "klavo-no-such-command-xyz"));
}

#[cfg(unix)]
#[test]
fn spawn_maps_a_signal_to_128_plus_its_number() {
    let env = Env {
        vars: vec![],
        notes: vec![],
    };
    let cmd = ["sh".into(), "-c".into(), "kill -TERM $$".into()];
    assert_eq!(run::spawn(&cmd, env).unwrap(), 143);
}

#[test]
fn file_in_other_format_is_skipped_with_a_note() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/app.yaml", "X: used\n");
    let keys = vec![fx.ana.clone(), fx.ben.clone(), fx.ci.clone()];
    fx.repo.write(
        "secrets/staging/tls.key",
        &common::secrets::sops_binary("key\n", &keys),
    );
    let env = fx.env(&[]).unwrap();
    assert_eq!(var(&env, "X"), Some("used"));
    assert!(
        env.notes
            .iter()
            .any(|n| n.contains("secrets/staging/tls.key") && n.contains("skipped")),
        "{:?}",
        env.notes
    );
}

#[test]
fn plaintext_file_in_a_group_stops_run_with_the_way_out() {
    let fx = Fx::new();
    fx.repo.write("secrets/staging/plain.yaml", "S: leakme\n");
    let err = fx.env(&[]).unwrap_err();
    assert!(
        matches!(&err, Error::PlaintextInGroup { path } if path == "secrets/staging/plain.yaml"),
        "{err}"
    );
}

/// On Windows, `npm`, `npx`, `yarn` and `code` are `.cmd` files, which
/// `std::process::Command` doesn't find: Klavo looks them up itself.
#[test]
fn windows_programs_resolve_through_path_and_pathext() {
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    let path = OsStr::new(r#"C:\bin;;"C:\Program Files\nodejs""#);
    let pathext = OsStr::new(".COM;.EXE;.BAT;.CMD");
    let node = Path::new(r"C:\Program Files\nodejs");
    let bin = Path::new(r"C:\bin");
    let files = [
        node.join("npm.CMD"),
        node.join("node.EXE"),
        bin.join("node.EXE"),
    ];
    let exists = |p: &Path| files.iter().any(|f| f == p);
    let find = |name: &str, ext: Option<&OsStr>| {
        run::windows_program(OsStr::new(name), Some(path), ext, &exists)
    };
    assert_eq!(find("npm", Some(pathext)), Some(node.join("npm.CMD")));
    // The first directory on PATH wins, as in cmd.exe.
    assert_eq!(find("node", Some(pathext)), Some(bin.join("node.EXE")));
    // Without PATHEXT, Windows's default list.
    assert_eq!(find("npm", None), Some(node.join("npm.CMD")));
    // Names with an extension or a directory are left to Windows.
    for given in ["npm.cmd", r"C:\x\npm", "./npm", "missing"] {
        assert_eq!(find(given, Some(pathext)), None::<PathBuf>, "{given}");
    }
    assert_eq!(
        run::windows_program(OsStr::new("npm"), None, Some(pathext), &exists),
        None
    );
}

#[test]
fn run_reads_values_through_sops() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/app.yaml", "A: one\nB: 2\n");
    fx.put(
        "secrets/ops/ops.env",
        Format::Dotenv,
        "C=\"three\\nlines\"\n",
        &["ana", "ci"],
    );
    let resolved = Cell::new(0);
    let mut sops = LazySops::new(Box::new(|| {
        resolved.set(resolved.get() + 1);
        Ok(common::sops())
    }));
    let env = fx.env_with(1, &[], &mut sops).unwrap();
    assert_eq!(var(&env, "A"), Some("one"));
    assert_eq!(var(&env, "B"), Some("2"));
    assert_eq!(var(&env, "C"), Some("three\nlines"));
    // Found once, used for both files.
    assert_eq!(resolved.get(), 1);
}

#[test]
fn run_never_asks_for_sops_without_a_file_to_read() {
    let fx = Fx::new();
    fx.repo.write(
        "secrets/staging/kms.yaml",
        &common::secrets::encrypt_with_kms("K: v\n", &[&Identity::generate()]),
    );
    let keys = vec![fx.ana.clone(), fx.ben.clone(), fx.ci.clone()];
    fx.repo.write(
        "secrets/staging/tls.key",
        &common::secrets::sops_binary("key\n", &keys),
    );
    let asked = Cell::new(false);
    let mut sops = LazySops::new(Box::new(|| {
        asked.set(true);
        Err(Error::NothingToDo {
            what: "sops was asked for".into(),
        })
    }));
    let env = fx.env_with(1, &[], &mut sops).unwrap();
    assert!(env.vars.is_empty());
    assert!(env.notes.iter().any(|n| n.contains("kms.yaml")));
    assert!(env.notes.iter().any(|n| n.contains("tls.key")));
    assert!(!asked.get(), "sops was resolved with nothing to decrypt");
}

#[test]
fn a_tampered_file_stops_run_with_the_way_out() {
    let fx = Fx::new();
    let path = "secrets/staging/app.yaml";
    fx.yaml(path, "A: hunter2\n");
    let full = fx.repo.path().join(path);
    let text = std::fs::read_to_string(&full).unwrap();
    let at = text.find("data:").unwrap() + "data:".len();
    let new = if &text[at..at + 1] == "A" { "B" } else { "A" };
    fx.repo
        .write(path, &format!("{}{new}{}", &text[..at], &text[at + 1..]));
    let err = fx.env(&[]).unwrap_err();
    let shown = err.to_string();
    assert!(
        shown.contains("restore it with `git checkout -- secrets/staging/app.yaml`"),
        "{shown}"
    );
}

/// sops quotes the plaintext when a value's type tag was changed.
#[test]
fn a_changed_type_tag_stops_run_without_the_value() {
    let fx = Fx::new();
    let path = "secrets/staging/app.yaml";
    fx.yaml(path, "A: SENTINEL-VALUE-42\n");
    let full = fx.repo.path().join(path);
    let text = std::fs::read_to_string(&full).unwrap();
    fx.repo.write(path, &common::secrets::retyped(&text, "A"));
    let shown = fx.env(&[]).unwrap_err().to_string();
    assert!(!shown.contains("SENTINEL"), "{shown}");
    assert!(
        shown.contains("it was changed without its key, so sops refuses it"),
        "{shown}"
    );
    assert!(
        shown.contains("restore it with `git checkout -- secrets/staging/app.yaml`"),
        "{shown}"
    );
}

/// `sops` may have to be downloaded first: that happens, and can fail,
/// before anyone is asked to approve a signature.
#[test]
fn run_resolves_sops_before_asking_for_keys() {
    let fx = Fx::new();
    fx.yaml("secrets/staging/app.yaml", "A: one\n");
    let ws = Workspace::find(fx.repo.path()).unwrap();
    let (agent, calls) = agent_with(vec![seeded_key(1)]);
    let mut unlock = Unlock::new(vec![agent], vec![], vec![], false);
    let mut prompt = NoPrompt;
    let mut sops = LazySops::new(Box::new(|| {
        Err(Error::NothingToDo {
            what: "sops was asked for".into(),
        })
    }));
    let mut ctx = Ctx {
        ws: &ws,
        unlock: &mut unlock,
        prompt: &mut prompt,
        key: None,
        now: time::OffsetDateTime::UNIX_EPOCH,
        sops: &mut sops,
    };
    let err = run::env_for(&mut ctx, &[]).unwrap_err();
    assert!(err.to_string().contains("sops was asked for"), "{err}");
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[cfg(unix)]
#[test]
fn linked_file_is_skipped_with_a_note() {
    let fx = Fx::new();
    fx.yaml("elsewhere/a.yaml", "TOKEN: linked\n");
    fx.yaml("secrets/staging/ok.yaml", "OK: v\n");
    std::os::unix::fs::symlink(
        "../../elsewhere/a.yaml",
        fx.repo.path().join("secrets/staging/link.yaml"),
    )
    .unwrap();

    let env = fx.env(&[]).unwrap();
    assert_eq!(var(&env, "OK"), Some("v"));
    assert_eq!(var(&env, "TOKEN"), None);
    assert!(
        env.notes.iter().any(
            |n| n.starts_with("`secrets/staging/link.yaml` was skipped: it is a symbolic link")
        ),
        "{:?}",
        env.notes
    );
}

/// What `variable_names` reads from `src` once the real `sops` encrypted it
/// with `rules`, sorted.
fn encrypted_names(format: Format, src: &str, rules: &Rules) -> Vec<String> {
    let key = Identity::generate().to_public().to_string();
    let text = encrypt_for_keys(format, src, rules, &[key]);
    let file = SopsFile::parse(format, &text).unwrap();
    let mut names = run::variable_names(&file.tree, format);
    names.sort();
    names
}

/// The names `values_of` gives for the plaintext `src`, sorted.
fn names_run_sets(format: Format, src: &str) -> Vec<String> {
    let mut names: Vec<String> = values(format, src).0.into_iter().map(|(n, _)| n).collect();
    names.sort();
    names
}

/// The way Kubernetes Secrets are usually encrypted: only their values.
fn secret_rules() -> Rules {
    Rules {
        encrypted_regex: Some("^(data|stringData)$".into()),
        ..Rules::default()
    }
}

#[test]
fn variable_names_match_what_run_sets() {
    let default = Rules::sops_default();
    let secret = "apiVersion: v1\nkind: Secret\nmetadata:\n    name: app\ntype: Opaque\ndata:\n    tls.crt: aGk=\n    TOKEN: aGk=\nstringData:\n    S: s\n";
    let cases = [
        (Format::Dotenv, "A=1\nB=\"x y\"\nC='z'\n", &default),
        (
            Format::Yaml,
            "port: 5432\nDB_URL: x\nnested:\n    a: 1\nlist:\n    - 1\n\"A=B\": x\nplain_unencrypted: y\n",
            &default,
        ),
        (
            Format::Json,
            "{\"API\": \"x\", \"N\": 1, \"obj\": {\"a\": 1}, \"T\": true}\n",
            &default,
        ),
        (Format::Yaml, secret, &secret_rules()),
        (
            Format::Json,
            "{\"kind\": \"Secret\", \"data\": {\"T\": \"aGk=\"}, \"stringData\": {\"S\": \"s\"}}\n",
            &secret_rules(),
        ),
        // Not a Secret: `data` is just a nested key.
        (
            Format::Yaml,
            "kind: Other\ndata:\n    X: 1\nY: 2\n",
            &secret_rules(),
        ),
    ];
    for (format, src, rules) in cases {
        let names = encrypted_names(format, src, rules);
        assert!(!names.is_empty(), "{src}");
        assert_eq!(names, names_run_sets(format, src), "{src}");
    }
    assert_eq!(
        encrypted_names(Format::Yaml, secret, &secret_rules()),
        ["S", "TOKEN"]
    );

    // `run` refuses a denied name; it is never one it would set.
    for (format, src, rules) in [
        (Format::Dotenv, "LD_PRELOAD=x\nTOKEN=y\n", &default),
        (Format::Yaml, "LD_PRELOAD: x\nTOKEN: y\n", &default),
        (
            Format::Yaml,
            "kind: Secret\nstringData:\n    LD_PRELOAD: x\n    TOKEN: y\n",
            &secret_rules(),
        ),
    ] {
        assert!(run::values_of(&doc(format, src), "f").is_err(), "{src}");
        assert_eq!(encrypted_names(format, src, rules), ["TOKEN"], "{src}");
    }
}

#[test]
fn a_secret_whose_kind_is_encrypted_gives_the_names_of_both_readings() {
    // With sops's default rules `kind` is encrypted too, so the names can't
    // tell a Secret from another file: they include what either would set.
    let src = "apiVersion: v1\nkind: Secret\nmetadata:\n    name: app\ndata:\n    tls.crt: aGk=\n    TOKEN: aGk=\nstringData:\n    S: s\n";
    assert_eq!(
        encrypted_names(Format::Yaml, src, &Rules::sops_default()),
        ["S", "TOKEN", "apiVersion", "kind"]
    );
    assert_eq!(names_run_sets(Format::Yaml, src), ["S", "TOKEN"]);
}

#[test]
fn a_forged_comment_that_adds_variables_stops_run() {
    let fx = Fx::new();
    let path = "secrets/staging/app.env";
    fx.put(path, Format::Dotenv, "A=1\n#hello\n", &["ana", "ben", "ci"]);
    let full = fx.repo.path().join(path);
    let text = std::fs::read_to_string(&full).unwrap();
    let forged = with_forged_comment(&text, &fx.ci_id, "hello\nEVIL=1");
    fx.repo.write(path, &forged);
    // What a review sees: one variable, and an encrypted comment.
    let file = SopsFile::parse(Format::Dotenv, &forged).unwrap();
    assert_eq!(run::variable_names(&file.tree, Format::Dotenv), ["A"]);
    // What sops prints: a second variable.
    assert_eq!(decrypt(&full, &fx.ci_id), "A=1\n#hello\nEVIL=1\n");

    let err = fx.env(&[]).unwrap_err();
    let Error::CantUse {
        path: shown,
        reason,
    } = &err
    else {
        panic!("{err:?}");
    };
    assert_eq!(shown, path);
    assert_eq!(
        reason,
        "its decrypted text holds variables its encrypted file doesn't show, so it may have been tampered with"
    );
}

#[test]
fn comments_that_stay_comments_dont_stop_run() {
    let fx = Fx::new();
    fx.put(
        "secrets/staging/app.env",
        Format::Dotenv,
        "#first\nA=1\n#second\n",
        &["ana", "ben", "ci"],
    );
    let env = fx.env(&[]).unwrap();
    assert_eq!(var(&env, "A"), Some("1"));
}
