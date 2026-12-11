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
use klavo::cli::editor::editor_words_for;
use klavo::cli::{ValueSource, render, value_source};
use klavo::config::{Klavo, Machine};
use klavo::ops::run::values_of;
use klavo::ops::{Access, FilePlan, MemberKind, RulesChange, SyncPlan, VarChange, VarChanges};
use klavo::sops::format::{Format, PlainDoc, Rules};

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
            .env_remove("EDITOR")
            .env_remove("KLAVO_SOPS")
            .env_remove("KLAVO_SOPS_MIRROR");
        let (var, value) = common::klavo_home_for_cli();
        cmd.env(var, value);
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
        let plain = common::secrets::decrypt(&self.repo.path().join(rel), &self.team.ci);
        let doc = PlainDoc::parse(Format::Dotenv, &plain).unwrap();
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
    assert_eq!(
        v.stdout.trim(),
        concat!("klavo ", env!("CARGO_PKG_VERSION"))
    );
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
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(!out.stdout.contains("later version"), "{}", out.stdout);
    assert!(out.stdout.contains("completions"), "{}", out.stdout);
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
fn grant_and_revoke_take_several_groups() {
    let fx = Fx::new();
    let g = fx.klavo(&[
        "group",
        "add",
        "prod",
        "prod/**",
        "-m",
        "ana",
        "--no-commit",
    ]);
    assert_eq!(g.code, 0, "{}", g.all());
    let before = fx.read(".sops.yaml");
    let bad = fx.klavo(&["grant", "bob", "staging", "prd", "--no-commit"]);
    assert_eq!(bad.code, 1, "{}", bad.all());
    assert_eq!(fx.read(".sops.yaml"), before);

    let g = fx.klavo(&["grant", "bob", "staging", "prod", "--no-commit"]);
    assert_eq!(g.code, 0, "{}", g.all());
    assert!(g.all().contains("bob to staging, prod"), "{}", g.all());
    let r = fx.klavo(&["revoke", "bob", "staging", "prod", "--no-commit"]);
    assert_eq!(r.code, 0, "{}", r.all());
    assert!(r.all().contains("bob from staging, prod"), "{}", r.all());
    assert_eq!(fx.read(".sops.yaml"), before);
}

#[test]
fn usage_errors_exit_2() {
    let fx = Fx::new();
    assert_eq!(fx.klavo(&["grant", "bob"]).code, 2);
    assert_eq!(fx.klavo(&["run", "true"]).code, 2);
}

#[test]
fn set_of_a_new_file_names_who_reads_it() {
    let fx = Fx::new();
    let out = fx.klavo_in(&["set", "secrets/staging/new.env", "X"], "v\n");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(
        out.stdout,
        "Set X in `secrets/staging/new.env`, a new file encrypted for the members of staging: ana and ci.\n"
    );
}

#[cfg(unix)]
#[test]
fn edit_of_a_new_file_names_who_reads_it() {
    let fx = Fx::new();
    let mut cmd = fx.command(&["edit", "secrets/staging/new.env"]);
    cmd.env("EDITOR", "sh -c 'printf \"X=1\\n\" > \"$0\"'");
    let out = fx.run_with(cmd, "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(
        out.stdout,
        "Created `secrets/staging/new.env`, encrypted for the members of staging: ana and ci.\n"
    );
}

#[cfg(unix)]
#[test]
fn edit_names_the_keys_the_rules_leave_plain() {
    let fx = Fx::with_config(|text| {
        text.replace(
            "klavo_group: staging\n",
            "klavo_group: staging\n    encrypted_regex: ^api_key$\n",
        )
    });
    let mut cmd = fx.command(&["edit", "secrets/staging/new.yaml"]);
    cmd.env(
        "EDITOR",
        "sh -c 'printf \"api_key: a\\npassword: b\\n\\\"bad\\\\u0001key\\\": c\\n\" > \"$0\"'",
    );
    let out = fx.run_with(cmd, "");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(
        out.stdout,
        "Created `secrets/staging/new.yaml`, encrypted for the members of staging: ana and ci.\n\
         Stored in plain text by the group's rules: `password`, `bad\\u{1}key`.\n"
    );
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
        rules_change: None,
        may_be_copied: false,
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
        leftovers: vec![],
        var_changes: None,
    };
    let text = render::sync_plan(&plan, &t.klavo);
    let expected = format!(
        "ben (ssh-ed25519 SHA256:full \u{2192} age1ben) gains access\n  staging  secrets/staging/app.env\n           secrets/staging/db.yaml\n\nci (machine {ci}) loses access\n  staging  secrets/staging/app.env\n"
    );
    assert_eq!(text, expected);
}

#[test]
fn sync_plan_shows_old_and_new_rules() {
    let t = team();
    let plan_to = |regex: &str| SyncPlan {
        files: vec![FilePlan {
            path: "secrets/staging/a.yaml".into(),
            group: "staging".into(),
            gains: vec![],
            loses: vec![],
            unknown: vec![],
            new_data_key: true,
            rules_change: Some(RulesChange {
                from: Rules::sops_default(),
                to: Rules {
                    encrypted_regex: Some(regex.into()),
                    ..Rules::default()
                },
            }),
            may_be_copied: false,
        }],
        ..SyncPlan::default()
    };
    assert_eq!(
        render::sync_plan(&plan_to("^[p&&[p]]assword$"), &t.klavo),
        "Encryption rules change from `unencrypted_suffix: _unencrypted` to `encrypted_regex: ^[p&&[p]]assword$`\n  staging  secrets/staging/a.yaml\n"
    );
    let text = render::sync_plan(&plan_to("a\nb"), &t.klavo);
    assert!(text.contains("`encrypted_regex: a\\u{A}b`"), "{text}");
}

#[test]
fn sync_plan_flags_files_that_may_be_copied() {
    let t = team();
    let plan = SyncPlan {
        files: vec![FilePlan {
            path: "secrets/staging/new.yaml".into(),
            group: "staging".into(),
            gains: vec![person("ben", "SHA256:full", "age1ben")],
            loses: vec![],
            unknown: vec![],
            new_data_key: false,
            rules_change: None,
            may_be_copied: true,
        }],
        ..SyncPlan::default()
    };
    let text = render::sync_plan(&plan, &t.klavo);
    assert!(
        text.contains("These files may have been copied from another group or repository: people who can already read the rest of their group gain access to them. Check where they came from.\n  staging  secrets/staging/new.yaml\n"),
        "{text}"
    );
}

fn var_change(group: &str, added: &[&str], removed: &[&str]) -> VarChange {
    VarChange {
        group: group.into(),
        added: added.iter().map(|s| s.to_string()).collect(),
        removed: removed.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn variable_changes_are_listed_per_group() {
    let changes = VarChanges {
        since: "`main`".into(),
        groups: vec![
            var_change("prod", &["DEBUG_HOOK", "TOKEN"], &["OLD_KEY"]),
            var_change("staging", &["API_URL"], &[]),
            var_change("ops\u{1b}[2J", &[], &["GONE\nX"]),
        ],
    };
    assert_eq!(
        render::var_changes(&changes),
        "Variables `klavo run` would set that changed since `main`:\n  prod: added `DEBUG_HOOK`, `TOKEN`; removed `OLD_KEY`\n  staging: added `API_URL`\n  ops\\u{1B}[2J: removed `GONE\\u{A}X`\n"
    );
    let none = VarChanges {
        since: "the last commit".into(),
        groups: vec![],
    };
    assert_eq!(render::var_changes(&none), "");
}

#[test]
fn sync_plan_shows_variable_changes() {
    let t = team();
    let plan = SyncPlan {
        files: vec![FilePlan {
            path: "secrets/staging/new.yaml".into(),
            group: "staging".into(),
            gains: vec![person("ben", "SHA256:full", "age1ben")],
            loses: vec![],
            unknown: vec![],
            new_data_key: false,
            rules_change: None,
            may_be_copied: true,
        }],
        unreadable: vec![],
        blocked: vec![("secrets/staging/y.env".into(), "it is broken".into())],
        leftovers: vec![],
        var_changes: Some(VarChanges {
            since: "`main`".into(),
            groups: vec![var_change("staging", &["NEW"], &[])],
        }),
    };
    let text = render::sync_plan(&plan, &t.klavo);
    let at = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("no {needle:?} in {text}"))
    };
    let block =
        "Variables `klavo run` would set that changed since `main`:\n  staging: added `NEW`\n";
    assert!(at("may have been copied") < at(block), "{text}");
    assert!(at(block) < at("Won't re-encrypt"), "{text}");
}

#[test]
fn status_shows_variable_changes_after_the_files() {
    let mut st = common::tui::status_with(&["ana"], common::tui::two_files());
    st.unmanaged_rules = 1;
    st.var_changes = Some(VarChanges {
        since: "the last commit".into(),
        groups: vec![var_change("default", &["NEW"], &[])],
    });
    let text = render::status(&st, "ana");
    let block = "Variables `klavo run` would set that changed since the last commit:\n  default: added `NEW`\n";
    let at = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("no {needle:?} in {text}"))
    };
    assert!(at("Files:") < at(block), "{text}");
    assert!(at(block) < at("1 creation rule"), "{text}");

    st.var_changes = None;
    assert!(!render::status(&st, "ana").contains("Variables"));
}

#[test]
fn rules_text_lists_every_set_selector() {
    assert_eq!(render::rules_text(&Rules::default()), "none");
    let r = Rules {
        unencrypted_comment_regex: Some("plain".into()),
        unencrypted_suffix: Some("_u".into()),
        mac_only_encrypted: true,
        ..Rules::default()
    };
    assert_eq!(
        render::rules_text(&r),
        "unencrypted_suffix: _u, unencrypted_comment_regex: plain, mac_only_encrypted: true"
    );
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
            rules_change: None,
            may_be_copied: false,
        }],
        unreadable: vec!["secrets/staging/x.env".into()],
        blocked: vec![("secrets/staging/y.env".into(), "it is broken".into())],
        leftovers: vec![],
        var_changes: None,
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
        rules_change: None,
        may_be_copied: false,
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

/// A signal that reaches Klavo while the editor runs doesn't kill it
/// before the temp file is wiped; the edit is cancelled.
#[cfg(unix)]
#[test]
fn edit_survives_signals_and_wipes_the_temp_file() {
    let fx = Fx::new();
    let before = fx.read("secrets/staging/a.env");
    for sig in ["INT", "HUP", "TERM", "QUIT"] {
        let seen = fx.home.path().join(format!("temp-{sig}"));
        let editor = format!(
            "sh -c 'printf \"%s\" \"$0\" > {}; kill -{sig} $PPID; sleep 1; printf \"X=edited\\n\" > \"$0\"'",
            seen.display()
        );
        let mut cmd = fx.command(&["edit", "secrets/staging/a.env"]);
        cmd.env("EDITOR", editor);
        let out = fx.run_with(cmd, "");
        // Ctrl-C and Ctrl-\ cancel once the editor ends; a hang-up or
        // terminate ends Klavo at once, as 128 + the signal, after wiping.
        match sig {
            "HUP" => assert_eq!(out.code, 129, "{sig}: {}", out.all()),
            "TERM" => assert_eq!(out.code, 143, "{sig}: {}", out.all()),
            _ => {
                assert_eq!(out.code, 1, "{sig}: {}", out.all());
                assert!(out.stderr.contains("cancelled"), "{sig}: {}", out.stderr);
            }
        }
        let temp = std::fs::read_to_string(&seen).unwrap();
        assert!(
            !std::path::Path::new(&temp).parent().unwrap().exists(),
            "{sig}"
        );
        assert_eq!(fx.read("secrets/staging/a.env"), before, "{sig}");
    }
}

#[test]
fn set_never_reads_a_terminal_it_cannot_hide() {
    assert!(matches!(value_source(true, true), Ok(ValueSource::Prompt)));
    assert!(matches!(value_source(false, true), Ok(ValueSource::Stdin)));
    assert!(matches!(value_source(false, false), Ok(ValueSource::Stdin)));
    let err = value_source(true, false).err().unwrap().to_string();
    assert!(err.contains("pipe the value in"), "{err}");
}

#[test]
fn machine_key_text_is_written_in_parts() {
    let key = zeroize::Zeroizing::new("AGE-SECRET-KEY-1ABC".to_string());
    let mut out = Vec::new();
    render::write_machine_key(&mut out, "ci", &key).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "Machine ci added. Its private key, shown only this once:\n\nAGE-SECRET-KEY-1ABC\n\nStore it as a secret in your CI (for example a GitHub Actions secret) and expose it to Klavo as KLAVO_AGE_KEY.\n"
    );
}

#[test]
fn windows_editor_path_with_backslashes_is_one_program() {
    let exe = r"C:\Program Files\Notepad++\notepad++.exe";
    let yes = |p: &std::path::Path| p == std::path::Path::new(exe);
    let no = |_: &std::path::Path| false;
    assert_eq!(
        editor_words_for(exe, true, &yes).unwrap(),
        vec![exe.to_string()]
    );
    assert_eq!(
        editor_words_for("code --wait", true, &no).unwrap(),
        vec!["code".to_string(), "--wait".to_string()]
    );
    // Elsewhere the value is always split, and nothing is looked up.
    let never = |_: &std::path::Path| -> bool { panic!("looked up") };
    assert_eq!(
        editor_words_for("vim -u NONE", false, &never).unwrap(),
        vec!["vim", "-u", "NONE"]
    );
}

/// A newline in a path or name can't start a forged line in an error.
#[test]
fn errors_keep_paths_and_names_on_one_line() {
    let forged = |out: &Out| out.all().lines().any(|l| l.starts_with("error: forged"));
    let fx = Fx::new();
    let out = fx.klavo(&["edit", "/elsewhere/x\nerror: forged.env"]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr.contains("x\\u{A}error: forged"),
        "{}",
        out.stderr
    );
    assert!(!forged(&out), "{}", out.all());

    let mut cmd = fx.command(&["edit", "secrets/staging/a.env"]);
    cmd.env("EDITOR", "'no-such\nerror: forged'");
    let out = fx.run_with(cmd, "");
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr.contains("no-such\\u{A}error: forged"),
        "{}",
        out.stderr
    );
    assert!(!forged(&out), "{}", out.all());

    let fx = Fx::with_config(|text| {
        text.replace(
            "- \"secrets/staging/**\"",
            "- \"secrets/staging\\nerror: forged/**\"",
        )
    });
    let out = fx.klavo(&["status"]);
    assert!(!forged(&out), "{}", out.all());
}

#[test]
fn sync_plan_tells_a_replaced_key_from_a_former_member() {
    let t = team();
    let ana_now = &t.klavo.people[0];
    let old = Access {
        who: "ana".into(),
        kind: MemberKind::Person {
            fingerprint: "SHA256:old".into(),
        },
        key: "age1old".into(),
    };
    let gone = person("dan", "SHA256:dan", "age1dan");
    let plan = SyncPlan {
        files: vec![FilePlan {
            path: "secrets/staging/a.env".into(),
            group: "staging".into(),
            gains: vec![],
            loses: vec![old, gone],
            unknown: vec![],
            new_data_key: true,
            rules_change: None,
            may_be_copied: false,
        }],
        unreadable: vec![],
        blocked: vec![],
        leftovers: vec![],
        var_changes: None,
    };
    assert_ne!(ana_now.age, "age1old");
    let text = render::sync_plan(&plan, &t.klavo);
    assert!(
        text.contains("ana's previous key (age1old) loses access"),
        "{text}"
    );
    assert!(!text.contains("ana (former member"), "{text}");
    assert!(
        text.contains("dan (former member age1dan) loses access"),
        "{text}"
    );
}

/// `klavo edit` under `script`, which gives it a pseudo-terminal for stdin,
/// stdout and stderr. The editor records Klavo's pid and the temp path.
#[cfg(unix)]
struct PtyEdit {
    script: std::process::Child,
    /// Keeps the pty's input open: an end of file must not answer a question.
    _stdin: Option<std::process::ChildStdin>,
    output: std::sync::Arc<std::sync::Mutex<String>>,
    pid_file: std::path::PathBuf,
    temp_file: std::path::PathBuf,
}

#[cfg(unix)]
impl PtyEdit {
    /// `None` when `script` isn't installed. `editor_body` is shell code run
    /// with the temp file as `$0`.
    fn start(fx: &Fx, editor_body: &str) -> Option<PtyEdit> {
        use std::io::Read;
        let pid_file = fx.home.path().join("klavo-pid");
        let temp_file = fx.home.path().join("temp-path");
        let editor = format!(
            "sh -c 'printf \"%s\" \"$PPID\" > {}; printf \"%s\" \"$0\" > {}; {editor_body}'",
            pid_file.display(),
            temp_file.display()
        );
        let mut all = vec![
            env!("CARGO_BIN_EXE_klavo").to_string(),
            "edit".into(),
            "secrets/staging/a.env".into(),
        ];
        let args: Vec<String> = if cfg!(target_os = "macos") {
            let mut out = vec!["-q".to_string(), "/dev/null".to_string()];
            out.append(&mut all);
            out
        } else {
            vec!["-qec".into(), shell_words::join(&all), "/dev/null".into()]
        };
        // The environment `fx.command` sets up, passed on through `script`.
        let env = fx.command(&[]);
        let mut script = Command::new("script");
        script.args(args).current_dir(fx.repo.path());
        for (k, v) in env.get_envs() {
            match v {
                Some(v) => script.env(k, v),
                None => script.env_remove(k),
            };
        }
        script.env("EDITOR", editor);
        let mut child = match script
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("skipped: `script` isn't installed");
                return None;
            }
            Err(e) => panic!("can't start script: {e}"),
        };
        let output = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let mut stdout = child.stdout.take().unwrap();
        let sink = output.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            while let Ok(n) = stdout.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock()
                    .unwrap()
                    .push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });
        Some(PtyEdit {
            _stdin: child.stdin.take(),
            script: child,
            output,
            pid_file,
            temp_file,
        })
    }

    fn shown(&self) -> String {
        self.output.lock().unwrap().clone()
    }

    /// Waits until the output contains `text`; fails the test after 10 s.
    fn wait_for(&mut self, text: &str) {
        let start = std::time::Instant::now();
        while !self.shown().contains(text) {
            if start.elapsed() > std::time::Duration::from_secs(10) {
                let _ = self.script.kill();
                panic!("never saw {text:?}:\n{}", self.shown());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    fn type_text(&mut self, text: &str) {
        let stdin = self._stdin.as_mut().unwrap();
        stdin.write_all(text.as_bytes()).unwrap();
        stdin.flush().unwrap();
    }

    fn klavo_pid(&self) -> i32 {
        std::fs::read_to_string(&self.pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn temp_dir_exists(&self) -> bool {
        let temp = std::fs::read_to_string(&self.temp_file).unwrap();
        std::path::Path::new(&temp).parent().unwrap().exists()
    }
}

#[cfg(unix)]
impl Drop for PtyEdit {
    fn drop(&mut self) {
        let _ = self.script.kill();
        let _ = self.script.wait();
    }
}

/// Whether process `pid` is gone (or a zombie nobody waits for any more).
#[cfg(unix)]
fn gone_within(pid: i32, limit: std::time::Duration) -> bool {
    let start = std::time::Instant::now();
    loop {
        // SAFETY: signal 0 only checks that the process exists.
        if unsafe { libc::kill(pid, 0) } != 0 {
            return true;
        }
        if start.elapsed() > limit {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Invalid text, so that Klavo asks "Edit again?".
#[cfg(unix)]
const WRITE_INVALID: &str = "printf \"not a line\\n\" > \"$0\"";

/// The terminal really goes away (its window closes, ssh drops) while
/// "Edit again?" waits: Klavo wipes the temp copy and exits.
#[cfg(unix)]
#[test]
fn terminal_closing_at_the_edit_again_question_wipes_and_exits() {
    let fx = Fx::new();
    let Some(mut pty) = PtyEdit::start(&fx, WRITE_INVALID) else {
        return;
    };
    pty.wait_for("Edit again?");
    let klavo = pty.klavo_pid();
    // Killing `script` closes the pty's master side: a real hang-up.
    let _ = pty.script.kill();
    let _ = pty.script.wait();
    let exited = gone_within(klavo, std::time::Duration::from_secs(10));
    if !exited {
        // SAFETY: ends the stuck process this test started.
        unsafe { libc::kill(klavo, libc::SIGKILL) };
    }
    assert!(exited, "klavo still runs after the terminal closed");
    assert!(!pty.temp_dir_exists(), "the temp copy is still there");
}

/// A hang-up signal while "Edit again?" waits, the terminal still open.
#[cfg(unix)]
#[test]
fn hang_up_at_the_edit_again_question_wipes_and_exits() {
    let fx = Fx::new();
    let Some(mut pty) = PtyEdit::start(&fx, WRITE_INVALID) else {
        return;
    };
    pty.wait_for("Edit again?");
    let klavo = pty.klavo_pid();
    // SAFETY: sends a hang-up to the klavo process this test started.
    unsafe { libc::kill(klavo, libc::SIGHUP) };
    let exited = gone_within(klavo, std::time::Duration::from_secs(10));
    if !exited {
        // SAFETY: ends the stuck process this test started.
        unsafe { libc::kill(klavo, libc::SIGKILL) };
    }
    assert!(
        exited,
        "klavo still waits after the hang-up:\n{}",
        pty.shown()
    );
    assert!(!pty.temp_dir_exists(), "the temp copy is still there");
}

/// Questions still read typed answers through the terminal checks: Enter
/// at "Edit again?" reopens the editor, and the fixed text is saved.
#[cfg(unix)]
#[test]
fn edit_again_in_a_terminal_reopens_the_editor() {
    let fx = Fx::new();
    let Some(mut pty) = PtyEdit::start(
        &fx,
        "if grep -q \"^X=\" \"$0\"; then printf \"not a line\\n\" > \"$0\"; else printf \"X=fixed\\n\" > \"$0\"; fi",
    ) else {
        return;
    };
    pty.wait_for("Edit again?");
    pty.type_text("\r");
    pty.wait_for("Saved `secrets/staging/a.env`");
    let klavo = pty.klavo_pid();
    assert!(gone_within(klavo, std::time::Duration::from_secs(10)));
    assert_eq!(fx.decrypted("secrets/staging/a.env", "X"), "fixed");
    assert!(!pty.temp_dir_exists());
}

#[test]
fn status_names_linked_and_duplicate_files() {
    let fx = Fx::new();
    let staging = fx.repo.path().join("secrets/staging");
    std::fs::hard_link(staging.join("a.env"), staging.join("b.env")).unwrap();
    let out = fx.klavo(&["status"]);
    assert_eq!(out.code, 3, "{}", out.all());
    assert!(
        out.stdout.contains("  linked or duplicated\n"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains(
            "secrets/staging/b.env  (staging): it is the same file on disk as `secrets/staging/a.env`"
        ),
        "{}",
        out.stdout
    );
}

#[test]
fn status_reads_sops_files_in_other_formats_like_any_other() {
    let fx = Fx::new();
    let keys = [Team::pub_of(&fx.team.ana), Team::pub_of(&fx.team.ci)];
    fx.repo.write(
        "secrets/staging/tls.key",
        &common::secrets::sops_binary("key\n", &keys),
    );
    fx.repo.write(
        "secrets/staging/short.key",
        &common::secrets::sops_binary("key\n", &keys[..1]),
    );
    let out = fx.klavo(&["status"]);
    assert_eq!(out.code, 3, "{}", out.all());
    assert!(
        out.stdout
            .contains("needs sync\n    secrets/staging/short.key  (staging)"),
        "{}",
        out.stdout
    );
    let (_, up_to_date) = out.stdout.split_once("up to date\n").unwrap();
    assert!(
        up_to_date.contains("    secrets/staging/tls.key  (staging)"),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("can't re-encrypt"), "{}", out.stdout);
    assert!(!out.stdout.contains("sops updatekeys"), "{}", out.stdout);
}

/// With only `SOPS_AGE_KEY` and no agent, its key unlocks, as a machine key.
#[test]
fn sops_age_key_alone_unlocks() {
    let fx = Fx::new();
    let report = fx.home.path().join("child-report");
    let mut args: Vec<String> = vec!["run".into(), "--".into()];
    args.extend(
        child_command()
            .into_iter()
            .map(|a| a.into_string().unwrap()),
    );
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let sops_only = |args: &[&str]| {
        let mut cmd = fx.command(args);
        cmd.env_remove("KLAVO_AGE_KEY")
            .env("SOPS_AGE_KEY", fx.team.ci.to_string().expose_secret());
        cmd
    };
    let mut cmd = sops_only(&args);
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
    assert!(seen.contains("SOPS_AGE_KEY=unset"), "{seen}");

    let status = fx.run_with(sops_only(&["status"]), "");
    assert_eq!(status.code, 0, "{}", status.all());
    assert!(
        status.stdout.contains("You: machine key of ci"),
        "{}",
        status.stdout
    );
}

/// In machine mode, commands that need your SSH key say so, instead of
/// asking for the variable that is already set.
#[test]
fn machine_mode_names_the_variable_in_the_way() {
    let fx = Fx::new();
    let out = fx.klavo(&["whoami"]);
    assert_eq!(out.code, 1, "{}", out.all());
    assert!(
        out.stderr
            .contains("run the command again without KLAVO_AGE_KEY"),
        "{}",
        out.stderr
    );
    let list = fx.klavo(&["key", "list"]);
    assert!(
        list.stdout
            .contains("uses the age key in KLAVO_AGE_KEY here"),
        "{}",
        list.stdout
    );
}

/// A failed commit after `machine add` still shows the key, once, and
/// then the failure; Klavo exits 1.
#[cfg(unix)]
#[test]
fn machine_add_shows_the_key_when_the_commit_fails() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    let hook = fx.repo.path().join(".git/hooks/pre-commit");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = fx.klavo(&["machine", "add", "deploy", "-g", "staging"]);
    assert_eq!(out.code, 1, "{}", out.all());
    let keys = out.all().matches("AGE-SECRET-KEY-1").count();
    assert_eq!(keys, 1, "{}", out.all());
    assert!(
        out.stdout.contains("shown only this once"),
        "{}",
        out.stdout
    );
    assert!(
        out.stderr
            .contains("git branch -D klavo/machine-add-deploy"),
        "{}",
        out.stderr
    );
}

/// Group patterns match paths relative to `.sops.yaml`'s directory, which
/// in a monorepo isn't the repository root.
#[test]
fn group_help_says_what_patterns_are_relative_to() {
    let fx = Fx::new();
    for cmd in ["add", "edit"] {
        let out = fx.klavo(&["group", cmd, "--help"]);
        assert_eq!(out.code, 0, "{}", out.all());
        assert!(
            out.stdout
                .contains("relative to the directory that holds .sops.yaml"),
            "{cmd}: {}",
            out.stdout
        );
        assert!(
            !out.stdout.contains("repository root"),
            "{cmd}: {}",
            out.stdout
        );
    }
}

/// A rerun after a sync that stopped midway lists the files the first run
/// re-encrypted but didn't commit, and commits them with the rest.
#[cfg(unix)]
#[test]
fn sync_rerun_lists_what_an_earlier_sync_left() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    let keys = [Team::pub_of(&fx.team.ana), Team::pub_of(&fx.team.ci)];
    fx.repo.write(
        "secrets/staging/z/b.env",
        &common::secrets::encrypt_for_keys(Format::Dotenv, "Y=1\n", &Rules::sops_default(), &keys),
    );
    fx.repo.git(&["add", "-A"]);
    fx.repo.git(&["commit", "-m", "b"]);
    let g = fx.klavo(&["grant", "bob", "staging"]);
    assert_eq!(g.code, 0, "{}", g.all());

    let dir = fx.repo.path().join("secrets/staging/z");
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o555);
    let failed = fx.klavo(&["sync", "--yes"]);
    mode(0o755);
    assert_eq!(failed.code, 1, "{}", failed.all());
    assert!(
        failed.stderr.contains("sync stopped at"),
        "{}",
        failed.all()
    );

    let out = fx.klavo(&["sync", "--yes"]);
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(
        out.stdout.contains(
            "Also committing 1 file an earlier sync re-encrypted but didn't commit:\n  secrets/staging/a.env\n"
        ),
        "{}",
        out.stdout
    );
    let committed = fx.repo.git(&["show", "--name-only", "--format=", "HEAD"]);
    let mut committed: Vec<&str> = committed.lines().collect();
    committed.sort();
    assert_eq!(
        committed,
        ["secrets/staging/a.env", "secrets/staging/z/b.env"]
    );
}

/// A person listed without a proof that their SSH key vouches for their
/// age key needs attention, and sync won't encrypt for them.
#[test]
fn missing_proof_makes_status_exit_3_and_sync_refuse() {
    let fx = Fx::with_config(|text| {
        text.lines()
            .filter(|l| !l.trim_start().starts_with("proof:"))
            .map(|l| format!("{l}\n"))
            .collect()
    });
    let out = fx.klavo(&["status"]);
    assert_eq!(out.code, 3, "{}", out.all());
    assert!(
        out.stdout.contains(
            "  needs attention: ana: no salt, or no valid proof that the SSH key vouches for the age key and salt\n"
        ),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains(
            "Ask ana to run `klavo onboard` on this branch, which lists a new age key for them; until then `klavo sync` refuses.\n"
        ),
        "{}",
        out.stdout
    );

    let g = fx.klavo(&["grant", "bob", "staging"]);
    assert_eq!(g.code, 0, "{}", g.all());
    let before = fx.read("secrets/staging/a.env");
    let sync = fx.klavo(&["sync", "--yes"]);
    assert_eq!(sync.code, 1, "{}", sync.all());
    assert!(sync.stderr.contains("ana"), "{}", sync.stderr);
    assert!(
        sync.stderr
            .contains("ask ana to run `klavo onboard` on this branch"),
        "{}",
        sync.stderr
    );
    assert_eq!(fx.read("secrets/staging/a.env"), before);
}

/// A hand-written proof that YAML would read as something else than text
/// doesn't block later config changes, and still counts as no proof.
#[test]
fn a_proof_that_looks_like_a_yaml_value_survives_a_config_change() {
    for odd in ["true", "null", "123", "yes", "1e3", "0x1F"] {
        let fx = Fx::with_config(|text| {
            text.lines()
                .map(|l| {
                    if l.trim_start().starts_with("proof:") {
                        let indent = &l[..l.len() - l.trim_start().len()];
                        format!("{indent}proof: \"{odd}\"\n")
                    } else {
                        format!("{l}\n")
                    }
                })
                .collect()
        });
        let out = fx.klavo(&["machine", "add", "deploy", "-g", "staging", "--no-commit"]);
        assert_eq!(out.code, 0, "{odd}: {}", out.all());
        let text = fx.read(".sops.yaml");
        assert!(text.contains(&format!("proof: \"{odd}\"")), "{odd}: {text}");
        let status = fx.klavo(&["status"]);
        assert_eq!(status.code, 3, "{odd}: {}", status.all());
        assert!(status.stdout.contains("klavo onboard"), "{}", status.stdout);
    }
}

/// With every file up to date, an uncommitted `set` is no reason to refuse.
#[test]
fn sync_with_nothing_to_do_ignores_uncommitted_changes() {
    let fx = Fx::new();
    let set = fx.klavo_in(&["set", "secrets/staging/a.env", "X"], "changed\n");
    assert_eq!(set.code, 0, "{}", set.all());
    let head = fx.repo.git(&["rev-parse", "HEAD"]);
    let changed = fx.read("secrets/staging/a.env");
    let out = fx.klavo(&["sync", "--yes"]);
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(
        out.stdout.contains("Nothing to re-encrypt."),
        "{}",
        out.stdout
    );
    assert_eq!(fx.repo.git(&["rev-parse", "HEAD"]), head);
    assert_eq!(fx.read("secrets/staging/a.env"), changed);
}

/// A sync that stopped after writing every file but before committing: the
/// rerun has nothing left to re-encrypt, yet commits what is left.
#[cfg(unix)]
#[test]
fn sync_rerun_with_only_leftovers_commits_them() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    let g = fx.klavo(&["grant", "bob", "staging"]);
    assert_eq!(g.code, 0, "{}", g.all());
    let hook = fx.repo.path().join(".git/hooks/pre-commit");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let failed = fx.klavo(&["sync", "--yes"]);
    assert_eq!(failed.code, 1, "{}", failed.all());
    std::fs::remove_file(&hook).unwrap();

    let out = fx.klavo(&["sync", "--yes"]);
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(
        !out.stdout.contains("Nothing to re-encrypt."),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains(
            "Committing 1 file an earlier sync re-encrypted but didn't commit:\n  secrets/staging/a.env\n"
        ),
        "{}",
        out.stdout
    );
    let committed = fx.repo.git(&["show", "--name-only", "--format=", "HEAD"]);
    assert_eq!(committed.trim(), "secrets/staging/a.env");
}

/// The first command that needs `sops` downloads it, saying so on stderr;
/// the next one finds it installed.
#[test]
fn first_use_prints_the_download_line_once() {
    if std::env::var_os("KLAVO_TEST_SOPS").is_some() {
        eprintln!("skipped: KLAVO_TEST_SOPS isn't the pinned release");
        return;
    }
    let bytes = std::fs::read(common::sops_path()).unwrap();
    let server = common::http::Server::start(common::http::Reply::Bytes(bytes));
    let fx = Fx::new();
    let klavo_home = tempfile::tempdir().unwrap();
    let set = |name: &str| {
        let mut cmd = fx.command(&["set", "secrets/staging/a.env", name]);
        cmd.env("KLAVO_HOME", klavo_home.path())
            .env("KLAVO_SOPS_MIRROR", server.url())
            .env_remove("KLAVO_SOPS");
        fx.run_with(cmd, "value")
    };
    let first = set("Y");
    assert_eq!(first.code, 0, "{}", first.all());
    assert_eq!(
        first
            .stderr
            .matches("Downloading sops 3.13.3 for Klavo (one time, ")
            .count(),
        1,
        "{}",
        first.stderr
    );
    assert!(first.stderr.contains(" MB)… done\n"), "{}", first.stderr);
    let second = set("Z");
    assert_eq!(second.code, 0, "{}", second.all());
    assert!(!second.stderr.contains("Downloading"), "{}", second.stderr);
    assert_eq!(server.count(), 1);
    assert_eq!(fx.decrypted("secrets/staging/a.env", "Z"), "value");
}

/// Without network access, the release file is downloaded by hand into a
/// folder and `KLAVO_SOPS_MIRROR` points at it: Klavo checks and installs
/// it, and the installed `sops` runs.
#[test]
fn sops_installs_from_a_folder_named_by_the_mirror() {
    if std::env::var_os("KLAVO_TEST_SOPS").is_some() {
        eprintln!("skipped: KLAVO_TEST_SOPS isn't the pinned release");
        return;
    }
    let pin = klavo::sops::pin::current().unwrap();
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join(pin.asset);
    std::fs::write(&file, std::fs::read(common::sops_path()).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let fx = Fx::new();
    let klavo_home = tempfile::tempdir().unwrap();
    let mut cmd = fx.command(&["set", "secrets/staging/a.env", "Y"]);
    cmd.env("KLAVO_HOME", klavo_home.path())
        .env("KLAVO_SOPS_MIRROR", folder.path())
        .env_remove("KLAVO_SOPS");
    let out = fx.run_with(cmd, "value");
    assert_eq!(out.code, 0, "{}", out.all());
    assert_eq!(fx.decrypted("secrets/staging/a.env", "Y"), "value");
}

/// A file that also lists a KMS key: `status` says it uses other keys,
/// without naming a Klavo version.
#[test]
fn status_names_files_with_other_keys() {
    let fx = Fx::new();
    fx.repo.write(
        "secrets/staging/kms.yaml",
        &common::secrets::encrypt_with_kms("a: 1\n", &[&fx.team.ana, &fx.team.ci]),
    );
    let out = fx.klavo(&["status"]);
    assert!(
        out.stdout
            .contains("uses keys other than age (not managed by Klavo)"),
        "{}",
        out.stdout
    );
    assert!(!out.stdout.contains("0.1"), "{}", out.stdout);
}

/// An INI file whose KMS key a later `[SOPS]` section seems to empty:
/// sops reads `[SOPS]` as data, so `status` says the file uses other keys.
#[test]
fn status_sees_a_kms_key_behind_a_lookalike_ini_section() {
    let fx = Fx::new();
    fx.repo.write(
        "secrets/staging/app.ini",
        &common::secrets::sops_ini_with_hidden_kms(&[
            Team::pub_of(&fx.team.ana),
            Team::pub_of(&fx.team.ci),
        ]),
    );
    let out = fx.klavo(&["status"]);
    let line = out
        .stdout
        .lines()
        .skip_while(|l| !l.contains("uses keys other than age"))
        .take(3)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(line.contains("app.ini"), "{}", out.stdout);
}

#[test]
fn status_names_ini_files_with_syntax_klavo_cant_check() {
    let fx = Fx::new();
    fx.repo.write(
        "secrets/staging/app.ini",
        &common::secrets::sops_ini_with_multiline_value(&[
            Team::pub_of(&fx.team.ana),
            Team::pub_of(&fx.team.ci),
        ]),
    );
    let out = fx.klavo(&["status"]);
    let line = out
        .stdout
        .lines()
        .skip_while(|l| !l.contains("uses INI syntax Klavo can't check"))
        .take(3)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(line.contains("app.ini"), "{}", out.stdout);
    assert!(
        !out.stdout.contains("keys other than age"),
        "{}",
        out.stdout
    );
}

#[test]
fn sign_line_names_the_agent_cleanly() {
    let line = klavo::cli::sign_line("1Password at /tmp/a\x1b[2Jb");
    assert!(line.contains("Approve Klavo's signature request in your password manager"));
    assert!(line.contains("1Password at /tmp/a"));
    assert!(!line.contains('\x1b'));
}

#[test]
fn onboard_help_offers_a_new_key() {
    let fx = Fx::new();
    let out = fx.klavo(&["onboard", "--help"]);
    assert_eq!(out.code, 0, "{}", out.all());
    assert!(out.stdout.contains("--new-key"), "{}", out.stdout);
    assert!(
        out.stdout.contains(
            "Pick a new salt, which gives you a new age key (for example after it leaked)"
        ),
        "{}",
        out.stdout
    );
}

#[test]
fn status_says_which_rules_were_edited_by_hand() {
    let fx = Fx::with_config(|text| {
        let rules = text.find("creation_rules:").unwrap();
        let tag = rules + text[rules..].find("klavo_group: staging").unwrap();
        let end = tag
            + text[tag..]
                .find("\n  - ")
                .unwrap_or(text.trim_end().len() - tag);
        let key = Identity::generate().to_public().to_string();
        format!("{},\n      {key}{}", &text[..end], &text[end..])
    });
    let out = fx.klavo(&["status"]);
    assert!(
        out.stdout
            .contains("Klavo's creation rules for staging in .sops.yaml were edited by hand"),
        "{}",
        out.all()
    );
}

mod editor_hardening {
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use klavo::cli::editor::{
        VIM_FLAGS, editor_args, hardening_args, is_klavo_temp_name, sweep_stale,
    };

    #[test]
    fn vim_and_neovim_get_flags() {
        for p in [
            "/usr/bin/vim",
            "/opt/x/bin/nvim",
            "/usr/bin/vim.basic",
            "nvim.exe",
        ] {
            assert_eq!(hardening_args(Path::new(p)), &VIM_FLAGS[..], "{p}");
        }
    }

    #[test]
    fn other_editors_get_no_flags() {
        for p in [
            "/bin/busybox",
            "/usr/bin/nvi",
            "/usr/bin/nano",
            "/usr/bin/vi",
            "code",
        ] {
            assert!(hardening_args(Path::new(p)).is_empty(), "{p}");
        }
    }

    #[test]
    fn editor_args_put_the_flags_before_the_users_words() {
        let mut want: Vec<String> = VIM_FLAGS.iter().map(|s| s.to_string()).collect();
        want.extend(["-u".to_string(), "NONE".to_string()]);
        let got = editor_args(
            &["vim".into(), "-u".into(), "NONE".into()],
            Some(Path::new("/usr/bin/vim")),
        );
        assert_eq!(got, want);
        assert_eq!(
            editor_args(&["code".into(), "--wait".into()], None),
            vec!["--wait".to_string()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn vi_is_followed_to_vim() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vim"), "").unwrap();
        std::os::unix::fs::symlink("vim", dir.path().join("vi")).unwrap();
        let found =
            klavo::cli::editor::resolve_program("vi", Some(dir.path().as_os_str())).unwrap();
        assert!(found.ends_with("vim"), "{found:?}");
        assert!(!hardening_args(&found).is_empty());
    }

    #[test]
    fn sweep_removes_only_stale_klavo_entries() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("klavo-abc123")).unwrap();
        std::fs::write(dir.path().join("klavo-abc123/a.env"), "K=v").unwrap();
        std::fs::write(dir.path().join("klavo-x1y2z3"), "K=v").unwrap();
        std::fs::create_dir(dir.path().join("klavo-fix")).unwrap();
        std::fs::create_dir(dir.path().join("other")).unwrap();
        sweep_stale(dir.path(), SystemTime::now());
        assert!(dir.path().join("klavo-abc123/a.env").exists());
        assert!(dir.path().join("klavo-x1y2z3").exists());
        sweep_stale(
            dir.path(),
            SystemTime::now() + Duration::from_secs(25 * 3600),
        );
        assert!(!dir.path().join("klavo-abc123").exists());
        assert!(!dir.path().join("klavo-x1y2z3").exists());
        assert!(dir.path().join("klavo-fix").exists());
        assert!(dir.path().join("other").exists());
    }

    #[test]
    fn only_names_klavo_creates_are_swept() {
        for name in ["klavo-a1B2c3", "klavo-sops-Z9y8X7"] {
            assert!(is_klavo_temp_name(name), "{name}");
        }
        for name in [
            "klavo-fix",
            "klavo-a1B2c3d",
            "klavo-",
            "klavo-sops-abc",
            "klavo-a1B2c!",
        ] {
            assert!(!is_klavo_temp_name(name), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn sweep_leaves_hard_links_alone() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let theirs = outside.path().join("keys.txt");
        std::fs::write(&theirs, "AGE-SECRET-KEY").unwrap();
        std::fs::hard_link(&theirs, dir.path().join("klavo-abc123")).unwrap();
        std::fs::create_dir(dir.path().join("klavo-def456")).unwrap();
        std::fs::hard_link(&theirs, dir.path().join("klavo-def456/a.env")).unwrap();
        sweep_stale(
            dir.path(),
            SystemTime::now() + Duration::from_secs(25 * 3600),
        );
        assert_eq!(std::fs::read_to_string(&theirs).unwrap(), "AGE-SECRET-KEY");
    }

    #[cfg(unix)]
    #[test]
    fn sweep_leaves_links_alone() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep.txt"), "keep").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("klavo-lnk123")).unwrap();
        sweep_stale(
            dir.path(),
            SystemTime::now() + Duration::from_secs(25 * 3600),
        );
        assert!(
            dir.path()
                .join("klavo-lnk123")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(outside.path().join("keep.txt").exists());
    }
}
