//! The single-pull-request onboarding flow, end to end, with fake agents
//! served on Unix sockets.
#![cfg(unix)]

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::agent_server::AgentServer;
use common::child::{child_command, sha256_hex};
use common::fake_agent::{FakeAgent, seeded_key};
use common::repo::TempRepo;

/// The test binary re-invoked as the child of `klavo run`.
#[test]
fn child_helper() {
    common::child::child_helper();
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

/// One person: their clone, their agent and their home.
struct Person {
    dir: PathBuf,
    agent: AgentServer,
    home: tempfile::TempDir,
}

impl Person {
    fn new(dir: &Path, seed: u8) -> Person {
        Person {
            dir: dir.to_path_buf(),
            agent: AgentServer::start(FakeAgent::new(vec![seeded_key(seed)])),
            home: tempfile::tempdir().unwrap(),
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_klavo"));
        cmd.args(args)
            .current_dir(&self.dir)
            .env("HOME", self.home.path())
            .env("SSH_AUTH_SOCK", self.agent.path())
            .env_remove("KLAVO_AGE_KEY")
            .env_remove("SOPS_AGE_KEY")
            .env_remove("SOPS_AGE_KEY_FILE")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("KLAVO_SOPS")
            .env_remove("KLAVO_SOPS_MIRROR");
        let (var, value) = common::klavo_home_for_cli();
        cmd.env(var, value);
        cmd
    }

    fn run(&self, mut cmd: Command, stdin: &str) -> Out {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// Runs klavo and fails the test unless it exits 0.
    fn klavo_ok(&self, args: &[&str], stdin: &str) -> Out {
        let out = self.run(self.command(args), stdin);
        assert_eq!(
            out.code, 0,
            "klavo {args:?}:\n{}\n{}",
            out.stdout, out.stderr
        );
        out
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

#[test]
fn init_then_onboard_then_sync_then_run() {
    let repo = TempRepo::new();
    let ana = Person::new(repo.path(), 1);

    // 1. ana sets Klavo up; the branch is merged into main.
    let init = ana.klavo_ok(&["init", "--name", "ana"], "");
    assert!(
        format!("{}{}", init.stdout, init.stderr).contains("Committed on `klavo/init`"),
        "{}",
        init.stdout
    );
    ana.git(&["checkout", "main"]);
    ana.git(&["merge", "--ff-only", "klavo/init"]);
    ana.git(&["push", "origin", "main"]);

    // 2. ana stores a value and commits it.
    let token = "s3cr3t-t0k3n-v4l";
    ana.klavo_ok(
        &["set", "secrets/app.env", "API_TOKEN"],
        &format!("{token}\n"),
    );
    ana.git(&["add", "secrets/app.env"]);
    ana.git(&["commit", "-m", "app secrets"]);
    ana.git(&["push", "origin", "main"]);

    // 3. ben onboards from his own clone.
    let origin = repo.git(&["remote", "get-url", "origin"]);
    let ben_dir = tempfile::tempdir().unwrap();
    let ben_path = ben_dir.path().canonicalize().unwrap().join("ben");
    let clone = Command::new("git")
        .args(["clone", origin.trim(), ben_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(clone.status.success());
    let ben = Person::new(&ben_path, 2);
    let onboard = ben.klavo_ok(&["onboard", "-g", "default", "--name", "ben"], "");
    let shown = format!("{}{}", onboard.stdout, onboard.stderr);
    assert!(shown.contains("klavo/onboard-ben"), "{shown}");

    // 4. ana re-encrypts on ben's branch.
    ana.git(&["fetch"]);
    ana.git(&["checkout", "klavo/onboard-ben"]);
    let sync = ana.klavo_ok(&["sync", "--yes"], "");
    assert!(
        sync.stdout.contains("ben (ssh-ed25519 SHA256:"),
        "{}",
        sync.stdout
    );
    assert!(sync.stdout.contains("gains access"), "{}", sync.stdout);
    assert!(
        format!("{}{}", sync.stdout, sync.stderr).contains("Committed on `klavo/onboard-ben`"),
        "{}",
        sync.stdout
    );

    // 5. ben pulls and runs with the secret.
    ben.git(&["pull"]);
    let report = ben.home.path().join("child-report");
    let mut args: Vec<String> = vec!["run".into(), "--".into()];
    args.extend(
        child_command()
            .into_iter()
            .map(|a| a.into_string().unwrap()),
    );
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut cmd = ben.command(&args);
    cmd.env("KLAVO_TEST_CHILD", "1")
        .env("KLAVO_TEST_CHILD_VAR", "API_TOKEN")
        .env("KLAVO_TEST_CHILD_OUT", &report);
    let out = ben.run(cmd, "");
    assert_eq!(out.code, 7, "{}\n{}", out.stdout, out.stderr);
    let seen = std::fs::read_to_string(&report).unwrap();
    assert!(
        seen.contains(&format!("VAR_SHA256={}", sha256_hex(token))),
        "{seen}"
    );
    assert!(!out.stdout.contains(token) && !out.stderr.contains(token));
}

#[test]
fn whoami_and_key_commands() {
    let repo = TempRepo::new();
    let ana = Person::new(repo.path(), 1);
    let who = ana.klavo_ok(&["whoami", "--name", "ana"], "");
    assert!(who.stdout.starts_with("ana ssh-ed25519 "), "{}", who.stdout);
    // name, ssh-ed25519, key, age key, salt, proof: one line to paste.
    assert_eq!(who.stdout.lines().count(), 1, "{}", who.stdout);
    let parts: Vec<&str> = who.stdout.split_whitespace().collect();
    assert_eq!(parts.len(), 6, "{}", who.stdout);
    assert!(parts[3].starts_with("age1"), "{}", who.stdout);
    assert!(
        klavo::key::Salt::parse(parts[4]).is_some(),
        "{}",
        who.stdout
    );
    // The base64 of an OpenSSH signature (`SSHSIG…`).
    assert!(parts[5].starts_with("U1NIU0lH"), "{}", who.stdout);
    let list = ana.klavo_ok(&["key", "list"], "");
    assert!(list.stdout.contains("SHA256:"), "{}", list.stdout);
    assert!(list.stdout.contains("key-1"), "{}", list.stdout);
    // Not listed here: no salt to derive with yet.
    let unlisted = ana.run(ana.command(&["key", "show"]), "");
    assert_eq!(unlisted.code, 1, "{}{}", unlisted.stdout, unlisted.stderr);
    assert!(
        unlisted
            .stderr
            .contains("this .sops.yaml doesn't list your SSH key"),
        "{}",
        unlisted.stderr
    );
    ana.klavo_ok(&["key", "check"], "");

    ana.klavo_ok(&["init", "--name", "ana", "--no-commit"], "");
    let show = ana.klavo_ok(&["key", "show"], "");
    assert!(show.stdout.trim().starts_with("age1"));
    let sops = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    assert!(
        sops.contains(&format!("age: {}\n", show.stdout.trim())),
        "{sops}"
    );
    // Listed now: whoami keeps the listed salt, so the age key is the same.
    let again = ana.klavo_ok(&["whoami"], "");
    let listed: Vec<&str> = again.stdout.split_whitespace().collect();
    assert_eq!(listed[3], show.stdout.trim());
    ana.klavo_ok(&["key", "check"], "");
}

#[test]
fn onboard_replacing_someones_keys_warns_first() {
    let repo = TempRepo::new();
    let ana = Person::new(repo.path(), 1);
    ana.klavo_ok(&["init", "--name", "ana", "--no-commit"], "");
    ana.git(&["add", "-A"]);
    ana.git(&["commit", "-m", "klavo"]);
    let other = Person::new(repo.path(), 3);
    let out = other.klavo_ok(&["onboard", "--name", "ana", "--no-commit"], "");
    assert!(
        out.stdout.starts_with("Warning: replaced ana's keys."),
        "{}",
        out.stdout
    );
}

/// ana alone in a repository with a secret file, committed.
fn solo_with_a_file(repo: &TempRepo) -> Person {
    let ana = Person::new(repo.path(), 1);
    ana.klavo_ok(&["init", "--name", "ana", "--no-commit"], "");
    ana.klavo_ok(&["set", "secrets/app.env", "API_TOKEN"], "t0k3n\n");
    ana.git(&["add", "-A"]);
    ana.git(&["commit", "-m", "klavo"]);
    ana
}

/// A new age key for your own entry isn't someone else's keys replaced: no
/// warning. Your files are re-encrypted for it in the same run, once you
/// confirm what changes (`--yes` without a terminal).
#[test]
fn onboard_new_key_for_yourself_reencrypts_your_files() {
    let repo = TempRepo::new();
    let ana = solo_with_a_file(&repo);
    let before = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();

    // Without a terminal, the question is refused as soon as it is sure,
    // saying what `--yes` agrees to.
    let asked = ana.run(ana.command(&["onboard", "--new-key"]), "");
    assert_ne!(asked.code, 0, "{}{}", asked.stdout, asked.stderr);
    assert!(asked.stderr.contains("--yes"), "{}", asked.stderr);
    assert!(
        asked
            .stderr
            .contains("would list a new age key for ana and re-encrypt 1 file"),
        "{}",
        asked.stderr
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap(),
        before
    );

    let out = ana.klavo_ok(&["onboard", "--new-key", "--yes"], "");
    assert!(!out.stdout.contains("Warning"), "{}", out.stdout);
    assert!(out.stdout.contains("gains access"), "{}", out.stdout);
    assert!(
        out.stdout.contains("ana's previous key (age1"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout
            .contains("Listed a new age key for ana.\nRe-encrypted 1 file for the new age key.\n"),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("klavo sync"), "{}", out.stdout);
    let files = ana.git(&["show", "--name-only", "--format=", "HEAD"]);
    assert_eq!(files, ".sops.yaml\nsecrets/app.env\n");
    // The file lists ana's new age key, and her previous one no more.
    let new_age = ana.klavo_ok(&["key", "show"], "").stdout.trim().to_string();
    let file = std::fs::read_to_string(repo.path().join("secrets/app.env")).unwrap();
    assert!(file.contains(&new_age), "{file}");
    let old_age = before
        .lines()
        .find_map(|l| l.trim().strip_prefix("age: "))
        .unwrap();
    assert!(!file.contains(old_age), "{file}");
    let sync = ana.klavo_ok(&["sync", "--yes"], "");
    assert!(
        sync.stdout.contains("Nothing to re-encrypt."),
        "{}",
        sync.stdout
    );
}

/// Without a salt, ana's age key now can't be derived, and nobody else is
/// in her group: onboard says so and asks before listing a new key.
#[test]
fn onboard_without_your_current_key_warns_when_youre_alone() {
    let repo = TempRepo::new();
    let ana = solo_with_a_file(&repo);
    let text = std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap();
    let edited: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("salt:"))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(repo.path().join(".sops.yaml"), &edited).unwrap();
    ana.git(&["commit", "-am", "ana's salt, gone"]);

    let asked = ana.run(ana.command(&["onboard"]), "");
    assert_ne!(asked.code, 0, "{}{}", asked.stdout, asked.stderr);
    assert!(asked.stderr.contains("--yes"), "{}", asked.stderr);
    assert!(
        asked.stderr.contains("only person in default"),
        "{}",
        asked.stderr
    );
    assert_eq!(
        std::fs::read_to_string(repo.path().join(".sops.yaml")).unwrap(),
        edited
    );

    let out = ana.klavo_ok(&["onboard", "--yes"], "");
    assert!(
        out.stdout.contains("You're the only person in default"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("Listed a new age key for ana."),
        "{}",
        out.stdout
    );
}

/// sops's own key variables don't turn the agent off: Klavo still knows
/// who you are from your SSH key.
#[test]
fn sops_key_variables_leave_the_agent_in_use() {
    let repo = TempRepo::new();
    let ana = Person::new(repo.path(), 1);
    let key_file = ana.home.path().join("keys.txt");
    let other = age::x25519::Identity::generate();
    std::fs::write(
        &key_file,
        format!(
            "{}\n",
            age::secrecy::ExposeSecret::expose_secret(&other.to_string())
        ),
    )
    .unwrap();
    for (var, value) in [
        ("SOPS_AGE_KEY_FILE", key_file.to_str().unwrap().to_string()),
        (
            "SOPS_AGE_KEY",
            age::secrecy::ExposeSecret::expose_secret(&other.to_string()).to_string(),
        ),
    ] {
        let mut cmd = ana.command(&["whoami", "--name", "ana"]);
        cmd.env(var, &value);
        let out = ana.run(cmd, "");
        assert_eq!(out.code, 0, "{var}: {}{}", out.stdout, out.stderr);
        assert!(
            out.stdout.starts_with("ana ssh-ed25519 "),
            "{var}: {}",
            out.stdout
        );
    }
}

/// `whoami` on one machine, `add` on another: the line carries the proof,
/// and the person added can be synced for.
#[test]
fn whoami_line_adds_a_person_who_can_be_synced() {
    let repo = TempRepo::new();
    let ana = Person::new(repo.path(), 1);
    ana.klavo_ok(&["init", "--name", "ana"], "");
    let ben = Person::new(repo.path(), 2);
    let line = ben.klavo_ok(&["whoami", "--name", "ben"], "").stdout;
    ana.klavo_ok(&["add", line.trim(), "-g", "default"], "");
    let status = ana.klavo_ok(&["status"], "");
    assert!(
        !status.stdout.contains("needs attention"),
        "{}",
        status.stdout
    );

    // Another age key under the same proof: refused.
    let mut parts: Vec<String> = line.split_whitespace().map(String::from).collect();
    parts[0] = "dan".into();
    let dans = Person::new(repo.path(), 3)
        .klavo_ok(&["whoami", "--name", "dan"], "")
        .stdout;
    parts[3] = dans.split_whitespace().nth(3).unwrap().to_string();
    let out = ana.run(ana.command(&["add", &parts.join(" ")]), "");
    assert_eq!(out.code, 1, "{}{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("proof"), "{}", out.stderr);
}
