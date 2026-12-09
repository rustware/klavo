//! The `klavo` binary, run in a throwaway repository in machine mode
//! (`KLAVO_AGE_KEY`), with `HOME` in a temp dir so no real agent is found.

mod common;

use std::io::Write;
use std::process::{Command, Stdio};
use std::str::FromStr;

use age::secrecy::ExposeSecret;
use age::x25519::Identity;
use common::child::{child_command, sha256_hex};
use common::repo::TempRepo;
use common::secrets::{Team, encrypt, sops_yaml, team};
use klavo::cli::render;
use klavo::config::{Klavo, Machine};
use klavo::ops::run::values_of;
use klavo::ops::{Access, FilePlan, MemberKind, SyncPlan};
use klavo_sops::{Format, Rules, SopsFile};

/// The test binary re-invoked by `run_passes_values_and_exit_code`.
#[test]
fn child_helper() {
    common::child::child_helper();
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

/// ana (person), ci (machine, whose key unlocks), bob (machine in no
/// group); `staging` = ana + ci holds `secrets/staging/a.env` with `X`.
struct Fx {
    repo: TempRepo,
    home: tempfile::TempDir,
    team: Team,
    /// The value of `X`: 16 random characters.
    value: String,
}

fn random16() -> String {
    Identity::generate().to_public().to_string()[10..26].to_string()
}

impl Fx {
    fn new() -> Fx {
        Fx::with_config(|text| text)
    }

    fn with_config(edit: impl FnOnce(String) -> String) -> Fx {
        let team = team();
        let mut k: Klavo = team.klavo.clone();
        k.add_machine(Machine {
            name: "bob".into(),
            age: Identity::generate().to_public().to_string(),
        })
        .unwrap();
        let repo = TempRepo::new();
        repo.write(".sops.yaml", &edit(sops_yaml(&k, &[])));
        let value = random16();
        repo.write(
            "secrets/staging/a.env",
            &encrypt(
                Format::Dotenv,
                &format!("X={value}\n"),
                &Rules::sops_default(),
                &[&team.ana, &team.ci],
            ),
        );
        repo.git(&["add", "-A"]);
        repo.git(&["commit", "-m", "secrets"]);
        repo.git(&["push", "origin", "main"]);
        Fx {
            repo,
            home: tempfile::tempdir().unwrap(),
            team,
            value,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_klavo"));
        cmd.args(args)
            .current_dir(self.repo.path())
            .env("HOME", self.home.path())
            .env("KLAVO_AGE_KEY", self.team.ci.to_string().expose_secret())
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SOPS_AGE_KEY")
            .env_remove("SOPS_AGE_KEY_FILE")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("VISUAL")
            .env_remove("EDITOR");
        cmd
    }

    fn run_with(&self, mut cmd: Command, stdin: &str) -> Out {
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

    /// Runs klavo with stdin a pipe holding `stdin`.
    fn klavo_in(&self, args: &[&str], stdin: &str) -> Out {
        self.run_with(self.command(args), stdin)
    }

    fn klavo(&self, args: &[&str]) -> Out {
        self.klavo_in(args, "")
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.repo.path().join(rel)).unwrap()
    }

    /// The value of `name` in the dotenv file `rel`, decrypted with ci's key.
    fn decrypted(&self, rel: &str, name: &str) -> String {
        let file = SopsFile::parse(Format::Dotenv, &self.read(rel)).unwrap();
        let doc = file.decrypt(&self.team.ci).unwrap();
        let (vars, _) = values_of(&doc, rel).unwrap();
        vars.iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.to_string())
            .unwrap()
    }
}

#[test]
fn version_and_help() {
    let fx = Fx::new();
    let v = fx.klavo(&["--version"]);
    assert_eq!(v.code, 0);
    assert_eq!(v.stdout.trim(), "klavo 0.0.0");
    let h = fx.klavo(&["--help"]);
    assert_eq!(h.code, 0, "{}", h.stderr);
    for cmd in [
        "init",
        "onboard",
        "whoami",
        "add",
        "remove",
        "grant",
        "revoke",
        "group",
        "machine",
        "sync",
        "status",
        "set",
        "edit",
        "run",
        "key",
        "completions",
    ] {
        assert!(
            h.stdout.lines().any(|l| l.trim_start().starts_with(cmd)),
            "--help doesn't list {cmd}:\n{}",
            h.stdout
        );
    }
}

#[test]
fn no_arguments_prints_help() {
    let fx = Fx::new();
    let out = fx.klavo(&[]);
    assert_eq!(out.code, 0);
    assert!(
        out.stdout
            .contains("The full-screen view comes in a later version")
    );
    assert!(out.stdout.contains("completions"));
}

#[test]
fn status_exit_codes() {
    let fx = Fx::new();
    let out = fx.klavo(&["status"]);
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(out.stdout.contains("up to date"), "{}", out.stdout);
    assert!(out.stdout.contains("machine key"), "{}", out.stdout);
    let g = fx.klavo(&["grant", "bob", "staging", "--no-commit"]);
    assert_eq!(g.code, 0, "{}", g.all());
    assert!(
        g.all()
            .contains("Changed `.sops.yaml`. Nothing was committed."),
        "{}",
        g.all()
    );
    let out = fx.klavo(&["status"]);
    assert_eq!(out.code, 3, "{}", out.all());
    assert!(out.stdout.contains("needs sync"), "{}", out.stdout);
}

#[test]
fn sync_requires_yes_without_terminal() {
    let fx = Fx::new();
    let g = fx.klavo(&["grant", "bob", "staging"]);
    assert_eq!(g.code, 0, "{}", g.all());
    assert!(
        g.all().contains("Committed on `klavo/grant-bob-staging`"),
        "{}",
        g.all()
    );
    let no = fx.klavo(&["sync"]);
    assert_eq!(no.code, 1, "{}", no.all());
    assert!(no.stderr.contains("--yes"), "{}", no.stderr);
    assert!(no.stdout.contains("bob (machine age1"), "{}", no.stdout);
    let yes = fx.klavo(&["sync", "--yes"]);
    assert_eq!(yes.code, 0, "{}", yes.all());
    assert!(
        yes.all().contains("Committed on `klavo/grant-bob-staging`"),
        "{}",
        yes.all()
    );
    let status = fx.klavo(&["status"]);
    assert_eq!(status.code, 0, "{}", status.all());
}

#[test]
fn set_from_stdin() {
    let fx = Fx::new();
    let new = random16();
    let out = fx.klavo_in(&["set", "secrets/staging/a.env", "X"], &format!("{new}\n"));
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(fx.decrypted("secrets/staging/a.env", "X"), new);
    for secret in [&new, &fx.value] {
        assert!(!out.stdout.contains(secret.as_str()));
        assert!(!out.stderr.contains(secret.as_str()));
    }
}

#[test]
fn run_passes_values_and_exit_code() {
    let fx = Fx::new();
    let report = fx.home.path().join("child-report");
    let mut args: Vec<String> = vec!["run".into(), "--".into()];
    args.extend(
        child_command()
            .into_iter()
            .map(|a| a.into_string().unwrap()),
    );
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut cmd = fx.command(&args);
    cmd.env("KLAVO_TEST_CHILD", "1")
        .env("KLAVO_TEST_CHILD_VAR", "X")
        .env("KLAVO_TEST_CHILD_OUT", &report);
    let out = fx.run_with(cmd, "");
    assert_eq!(out.code, 7, "{}", out.all());
    let seen = std::fs::read_to_string(&report).unwrap();
    assert!(
        seen.contains(&format!("VAR_SHA256={}", sha256_hex(&fx.value))),
        "{seen}"
    );
    assert!(seen.contains("KLAVO_AGE_KEY=unset"), "{seen}");
    assert!(
        out.stdout.contains(&sha256_hex(&fx.value)),
        "{}",
        out.stdout
    );
    assert!(!out.all().contains(&fx.value));
}

/// Ctrl-C reaches the child (same process group); klavo itself waits and
/// returns the child's code instead of dying first.
#[cfg(unix)]
#[test]
fn run_leaves_ctrl_c_to_the_child() {
    let fx = Fx::new();
    let out = fx.klavo(&[
        "run",
        "--",
        "sh",
        "-c",
        "trap 'exit 5' INT; kill -INT $PPID; sleep 1; exit 9",
    ]);
    assert_eq!(out.code, 9, "{}", out.all());
    // The child starts with Ctrl-C's default action, not an inherited "ignore".
    let out = fx.klavo(&["run", "--", "sh", "-c", "kill -INT $$; sleep 1; exit 9"]);
    assert_eq!(out.code, 130, "{}", out.all());
}

#[test]
fn escaped_output() {
    let fx = Fx::with_config(|text| {
        text.replace(
            "- \"secrets/staging/**\"",
            "- \"secrets/staging/\\e[2J/**\"",
        )
    });
    let out = fx.klavo(&["status"]);
    assert!(out.all().contains("\\u{1B}[2J"), "{}", out.all());
    assert!(!out.all().contains('\u{1b}'), "{}", out.all());
}

#[test]
fn typo_suggestion() {
    let fx = Fx::new();
    let out = fx.klavo(&["grant", "ci", "stagin", "--no-commit"]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr.contains("did you mean \"staging\"?"),
        "{}",
        out.stderr
    );
}

#[test]
fn machine_add_prints_key_once() {
    let fx = Fx::new();
    let out = fx.klavo(&["machine", "add", "deploy", "-g", "staging", "--no-commit"]);
    assert_eq!(out.code, 0, "{}", out.all());
    let all = out.all();
    let keys: Vec<&str> = all
        .lines()
        .filter(|l| l.contains("AGE-SECRET-KEY-1"))
        .collect();
    assert_eq!(keys.len(), 1, "{}", out.all());
    assert!(
        out.stdout
            .contains("Machine deploy added. Its private key, shown only this once:")
    );
    assert!(out.stdout.contains("expose it to Klavo as KLAVO_AGE_KEY."));
    let id = Identity::from_str(keys[0].trim()).unwrap();
    assert!(fx.read(".sops.yaml").contains(&id.to_public().to_string()));
}

#[test]
fn group_flag_takes_repeats_and_commas() {
    let fx = Fx::new();
    let add = fx.klavo(&[
        "group",
        "add",
        "prod",
        "secrets/prod/**",
        "-m",
        "ana",
        "--no-commit",
    ]);
    assert_eq!(add.code, 0, "{}", add.all());
    let qa = fx.klavo(&[
        "group",
        "add",
        "qa",
        "secrets/qa/**",
        "--member",
        "ana",
        "--no-commit",
    ]);
    assert_eq!(qa.code, 0, "{}", qa.all());
    let out = fx.klavo(&[
        "machine",
        "add",
        "deploy",
        "--age",
        &Identity::generate().to_public().to_string(),
        "-g",
        "staging,prod",
        "-g",
        "qa",
        "--no-commit",
    ]);
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(!out.all().contains("AGE-SECRET-KEY-1"));
    let status = fx.klavo(&["status"]);
    for group in ["staging", "prod", "qa"] {
        let line = status
            .stdout
            .lines()
            .skip_while(|l| !l.trim_start().starts_with(group))
            .nth(1)
            .unwrap_or_default()
            .to_string();
        assert!(line.contains("deploy"), "{group}: {}", status.stdout);
    }
}

#[test]
fn completions_zsh() {
    let fx = Fx::new();
    let out = fx.klavo(&["completions", "zsh"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.starts_with("#compdef klavo"), "{}", out.stdout);
}

#[test]
fn usage_errors_exit_2() {
    let fx = Fx::new();
    assert_eq!(fx.klavo(&["grant", "bob"]).code, 2);
    assert_eq!(fx.klavo(&["run", "true"]).code, 2);
}

#[cfg(unix)]
#[test]
fn edit_saves_and_wipes_the_temp_file() {
    let fx = Fx::new();
    let seen = fx.home.path().join("temp-path");
    let editor = format!(
        "sh -c 'printf \"%s\" \"$0\" > {}; printf \"X=edited\\n\" > \"$0\"'",
        seen.display()
    );
    let mut cmd = fx.command(&["edit", "secrets/staging/a.env"]);
    cmd.env("EDITOR", editor);
    let out = fx.run_with(cmd, "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(fx.decrypted("secrets/staging/a.env", "X"), "edited");
    let temp = std::fs::read_to_string(&seen).unwrap();
    assert!(temp.ends_with("a.env"), "{temp}");
    assert!(!std::path::Path::new(&temp).exists());
    assert!(!std::path::Path::new(&temp).parent().unwrap().exists());
    assert!(!out.all().contains(&fx.value));
}

#[cfg(unix)]
#[test]
fn edit_without_terminal_discards_invalid_text() {
    let fx = Fx::new();
    let before = fx.read("secrets/staging/a.env");
    let mut cmd = fx.command(&["edit", "secrets/staging/a.env"]);
    cmd.env("EDITOR", "sh -c 'printf \"not a line\\n\" > \"$0\"'");
    let out = fx.run_with(cmd, "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(out.stderr.contains("can't be saved"), "{}", out.stderr);
    assert_eq!(fx.read("secrets/staging/a.env"), before);
}

fn person(name: &str, fp: &str, key: &str) -> Access {
    Access {
        who: name.into(),
        kind: MemberKind::Person {
            fingerprint: fp.into(),
        },
        key: key.into(),
    }
}

#[test]
fn sync_plan_layout() {
    let t = team();
    let ci = Team::pub_of(&t.ci);
    let ben = person("ben", "SHA256:full", "age1ben");
    let ci_access = Access {
        who: "ci".into(),
        kind: MemberKind::Machine,
        key: ci.clone(),
    };
    let file = |path: &str, gains: Vec<Access>, loses: Vec<Access>| FilePlan {
        path: path.into(),
        group: "staging".into(),
        new_data_key: !loses.is_empty(),
        gains,
        loses,
        unknown: vec![],
        rules_change: false,
    };
    let plan = SyncPlan {
        files: vec![
            file(
                "secrets/staging/app.env",
                vec![ben.clone()],
                vec![ci_access],
            ),
            file("secrets/staging/db.yaml", vec![ben], vec![]),
        ],
        unreadable: vec![],
        blocked: vec![],
    };
    let text = render::sync_plan(&plan, &t.klavo);
    let expected = format!(
        "ben (ssh-ed25519 SHA256:full) gains access\n  staging  secrets/staging/app.env\n           secrets/staging/db.yaml\n\nci (machine {ci}) loses access\n  staging  secrets/staging/app.env\n"
    );
    assert_eq!(text, expected);
}

#[test]
fn sync_plan_names_former_members_and_unknown_keys() {
    let t = team();
    let mut gone = person("dan", "SHA256:dan", "age1dan");
    gone.kind = MemberKind::Machine;
    let plan = SyncPlan {
        files: vec![FilePlan {
            path: "secrets/staging/\nfake.env".into(),
            group: "staging".into(),
            gains: vec![],
            loses: vec![gone],
            unknown: vec!["age1stranger".into()],
            new_data_key: true,
            rules_change: false,
        }],
        unreadable: vec!["secrets/staging/x.env".into()],
        blocked: vec![("secrets/staging/y.env".into(), "it is broken".into())],
    };
    let text = render::sync_plan(&plan, &t.klavo);
    assert!(
        text.contains("dan (former member age1dan) loses access"),
        "{text}"
    );
    assert!(text.contains("secrets/staging/\\u{A}fake.env"), "{text}");
    assert!(text.contains("age1stranger"), "{text}");
    assert!(text.contains("Klavo doesn't know"), "{text}");
    assert!(text.contains("secrets/staging/x.env"), "{text}");
    assert!(text.contains("you're not a recipient"), "{text}");
    assert!(
        text.contains("secrets/staging/y.env: it is broken"),
        "{text}"
    );
}

#[test]
fn file_count_follows_what_apply_writes() {
    let plan_file = |gains: usize, rotate: bool, unknown: bool| FilePlan {
        path: "p".into(),
        group: "g".into(),
        gains: (0..gains)
            .map(|_| person("ben", "SHA256:x", "age1ben"))
            .collect(),
        loses: vec![],
        unknown: if unknown {
            vec!["age1u".into()]
        } else {
            vec![]
        },
        new_data_key: rotate,
        rules_change: false,
    };
    // Only unknown keys: written only when they are dropped.
    assert!(!plan_file(0, false, true).is_written(false));
    assert!(plan_file(0, false, true).is_written(true));
    assert!(plan_file(1, false, false).is_written(false));
    assert!(plan_file(0, true, false).is_written(false));
    assert!(!plan_file(0, false, false).is_written(true));
}

#[test]
fn sync_without_terminal_keeps_unknown_keys_and_says_so() {
    let fx = Fx::new();
    let stranger = Team::pub_of(&fx.team.stranger);
    let ana = Team::pub_of(&fx.team.ana);
    let ci = Team::pub_of(&fx.team.ci);
    fx.repo.write(
        "secrets/staging/b.env",
        &common::secrets::encrypt_for_keys(
            Format::Dotenv,
            "Y=1\n",
            &Rules::sops_default(),
            &[ana, ci, stranger.clone()],
        ),
    );
    fx.repo.git(&["add", "-A"]);
    fx.repo.git(&["commit", "-m", "b"]);
    let out = fx.klavo(&["sync", "--yes"]);
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(out.stdout.contains(&stranger), "{}", out.stdout);
    assert!(out.stdout.contains("--drop-unknown"), "{}", out.stdout);
    assert!(
        out.stdout.contains("Nothing to re-encrypt."),
        "{}",
        out.stdout
    );
    assert!(fx.read("secrets/staging/b.env").contains(&stranger));
}
