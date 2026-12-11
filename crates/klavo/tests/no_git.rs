//! Klavo in a plain folder with a `.sops.yaml`: no git repository, and
//! in some tests no git on `PATH` at all. Every command works; nothing is
//! committed, and Klavo says so.

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use age::secrecy::ExposeSecret;
use age::x25519::Identity;
use common::child::{child_command, sha256_hex};
use common::fake_agent::{FakeAgent, proof, seeded_key};
use common::secrets::{Team, encrypt, encrypt_for_keys, sops_yaml, team, try_decrypt};
use klavo::Error;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::cli::render;
use klavo::config::{Group, Klavo, Machine, Person, SopsYaml};
use klavo::key::{Salt, derive};
use klavo::ops::run::values_of;
use klavo::ops::{self, Ctx};
use klavo::prompt::NoPrompt;
use klavo::sops::LazySops;
use klavo::sops::SopsFailure;
use klavo::sops::format::{Format, PlainDoc, Rules};
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;

/// The test binary re-invoked by the `run` steps.
#[test]
fn child_helper() {
    common::child::child_helper();
}

/// A folder outside any git repository.
fn plain_dir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dunce::canonicalize(dir.path()).unwrap();
    assert!(!Workspace::find(&path).unwrap().in_git);
    (dir, path)
}

fn write(dir: &Path, rel: &str, text: &str) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn random16() -> String {
    Identity::generate().to_public().to_string()[10..26].to_string()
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

/// The `klavo` binary in machine mode (ci's key) in a plain folder: ana
/// (person), ci and bob (machines); `staging` = ana + ci holds
/// `secrets/staging/a.env` with `X`.
struct Cli {
    _dir: tempfile::TempDir,
    root: PathBuf,
    home: tempfile::TempDir,
    team: Team,
    value: String,
    /// `PATH` for klavo, when it must not find git.
    path: Option<PathBuf>,
}

impl Cli {
    fn new(git_on_path: bool) -> Cli {
        let team = team();
        let mut k: Klavo = team.klavo.clone();
        k.add_machine(Machine {
            name: "bob".into(),
            age: Identity::generate().to_public().to_string(),
        })
        .unwrap();
        let (dir, root) = plain_dir();
        write(&root, ".sops.yaml", &sops_yaml(&k, &[]));
        let value = random16();
        write(
            &root,
            "secrets/staging/a.env",
            &encrypt(
                Format::Dotenv,
                &format!("X={value}\n"),
                &Rules::sops_default(),
                &[&team.ana, &team.ci],
            ),
        );
        let home = tempfile::tempdir().unwrap();
        let path = (!git_on_path).then(|| {
            // Only a shell, for the editor.
            let bin = home.path().join("bin");
            std::fs::create_dir(&bin).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink("/bin/sh", bin.join("sh")).unwrap();
            bin
        });
        Cli {
            _dir: dir,
            root,
            home,
            team,
            value,
            path,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_klavo"));
        cmd.args(args)
            .current_dir(&self.root)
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
        if let Some(path) = &self.path {
            cmd.env("PATH", path);
        }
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

    fn klavo_in(&self, args: &[&str], stdin: &str) -> Out {
        self.run_with(self.command(args), stdin)
    }

    fn klavo(&self, args: &[&str]) -> Out {
        self.klavo_in(args, "")
    }

    /// The value of `name` in the dotenv file `rel`, decrypted with ci's key.
    fn decrypted(&self, rel: &str, name: &str) -> String {
        let plain = common::secrets::decrypt(&self.root.join(rel), &self.team.ci);
        let doc = PlainDoc::parse(Format::Dotenv, &plain).unwrap();
        let (vars, _) = values_of(&doc, rel).unwrap();
        vars.iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.to_string())
            .unwrap()
    }

    /// `run` with the helper child, which reports the hash of `X`.
    fn run_reports_x(&self, from: &Path) -> String {
        let report = self.home.path().join("child-report");
        let mut args: Vec<String> = vec!["run".into(), "--".into()];
        args.extend(
            child_command()
                .into_iter()
                .map(|a| a.into_string().unwrap()),
        );
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut cmd = self.command(&args);
        cmd.current_dir(from)
            .env("KLAVO_TEST_CHILD", "1")
            .env("KLAVO_TEST_CHILD_VAR", "X")
            .env("KLAVO_TEST_CHILD_OUT", &report);
        let out = self.run_with(cmd, "");
        assert_eq!(out.code, 7, "{}", out.all());
        std::fs::read_to_string(&report).unwrap()
    }

    fn every_command(&self) {
        let not_committed = "isn't in a git repository, so nothing was committed";

        let out = self.klavo(&["status"]);
        assert_eq!(out.code, 0, "{}", out.all());
        assert!(out.stdout.contains("up to date"), "{}", out.stdout);

        let new = random16();
        let out = self.klavo_in(&["set", "secrets/staging/a.env", "X"], &format!("{new}\n"));
        assert_eq!(out.code, 0, "{}", out.all());
        assert_eq!(self.decrypted("secrets/staging/a.env", "X"), new);
        assert!(!out.all().contains(&new) && !out.all().contains(&self.value));

        // From a folder below the one with `.sops.yaml`.
        let seen = self.run_reports_x(&self.root.join("secrets/staging"));
        assert!(
            seen.contains(&format!("VAR_SHA256={}", sha256_hex(&new))),
            "{seen}"
        );

        #[cfg(unix)]
        {
            let mut cmd = self.command(&["edit", "secrets/staging/a.env"]);
            cmd.env("EDITOR", "sh -c 'printf \"X=edited\\n\" > \"$0\"'");
            let out = self.run_with(cmd, "");
            assert_eq!(out.code, 0, "{}", out.all());
            assert_eq!(self.decrypted("secrets/staging/a.env", "X"), "edited");
        }

        let out = self.klavo(&["grant", "bob", "staging"]);
        assert_eq!(out.code, 0, "{}", out.all());
        assert!(out.all().contains(not_committed), "{}", out.all());
        assert!(!out.all().contains("pull request"), "{}", out.all());
        let out = self.klavo(&["status"]);
        assert_eq!(out.code, 3, "{}", out.all());
        assert!(out.stdout.contains("needs sync"), "{}", out.stdout);

        let out = self.klavo(&["sync", "--yes"]);
        assert_eq!(out.code, 0, "{}", out.all());
        assert!(out.all().contains("Re-encrypted 1 file"), "{}", out.all());
        assert!(out.all().contains(not_committed), "{}", out.all());
        assert_eq!(self.klavo(&["status"]).code, 0);

        let out = self.klavo(&["revoke", "bob", "staging"]);
        assert_eq!(out.code, 0, "{}", out.all());
        assert!(out.all().contains(not_committed), "{}", out.all());
        let out = self.klavo(&["sync", "--yes"]);
        assert_eq!(out.code, 0, "{}", out.all());
        assert_eq!(self.klavo(&["status"]).code, 0);

        // Without history, a removed member's key is one Klavo doesn't know.
        assert_eq!(self.klavo(&["grant", "bob", "staging"]).code, 0);
        assert_eq!(self.klavo(&["sync", "--yes"]).code, 0);
        let out = self.klavo(&["remove", "bob"]);
        assert_eq!(out.code, 0, "{}", out.all());
        assert!(
            out.all().contains("klavo sync --drop-unknown"),
            "{}",
            out.all()
        );
        let out = self.klavo(&["sync", "--yes"]);
        assert_eq!(out.code, 0, "{}", out.all());
        assert!(
            out.stdout.contains("doesn't know who was listed before"),
            "{}",
            out.stdout
        );
        assert_eq!(self.klavo(&["status"]).code, 3);
        let out = self.klavo(&["sync", "--yes", "--drop-unknown"]);
        assert_eq!(out.code, 0, "{}", out.all());
        assert_eq!(self.klavo(&["status"]).code, 0);

        // Changes are allowed on top of files that changed since: there is
        // no commit to compare with.
        let out = self.klavo(&["group", "add", "prod", "prod/**", "-m", "ci"]);
        assert_eq!(out.code, 0, "{}", out.all());
        let out = self.klavo(&["group", "remove", "prod"]);
        assert_eq!(out.code, 0, "{}", out.all());

        assert!(!self.root.join(".git").exists());
    }
}

#[test]
fn commands_work_in_a_plain_folder() {
    Cli::new(true).every_command();
}

#[test]
fn commands_work_without_git_installed() {
    let cli = Cli::new(false);
    let out = cli.klavo(&["status"]);
    assert!(!out.all().contains("git"), "{}", out.all());
    cli.every_command();
}

// `onboard`, `grant`, `revoke` and `sync` as people do them, with keys from
// an agent.

fn agent_key(k: &ssh_key::PrivateKey) -> AgentKey {
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: k.comment().into(),
    }
}

fn unlock_for(seed: u8) -> Unlock {
    let agent = Agent::new(
        AgentKind::EnvSocket,
        "test".into(),
        Box::new(FakeAgent::new(vec![seeded_key(seed)])),
    );
    Unlock::new(vec![agent], vec![], vec![], false)
}

/// The age key the SSH key `seed` derives with `salt`.
fn derived(seed: u8, salt: &Salt) -> Identity {
    let key = seeded_key(seed);
    let mut agent = Agent::new(
        AgentKind::EnvSocket,
        "test".into(),
        Box::new(FakeAgent::new(vec![key.clone()])),
    );
    derive(&mut agent, &agent_key(&key), salt).unwrap().identity
}

const SRC: &str = "token: abc123\n";

/// ana (key 1, listed) and the machine ci in `default` (`secrets/**`),
/// which holds `secrets/a.yaml`. ben (key 2) isn't listed yet.
struct Team2 {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Team2 {
    fn new() -> Team2 {
        let salt = Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap();
        let ana_id = derived(1, &salt);
        let ana_age = ana_id.to_public().to_string();
        let ci = Identity::generate();
        let mut k = Klavo::new();
        k.add_person(Person {
            name: "ana".into(),
            ssh: agent_key(&seeded_key(1)).public_line(),
            proof: Some(proof(&seeded_key(1), &ana_age, &salt)),
            age: ana_age.clone(),
            salt: Some(salt),
        })
        .unwrap();
        k.add_machine(Machine {
            name: "ci".into(),
            age: ci.to_public().to_string(),
        })
        .unwrap();
        k.add_group(Group {
            name: "default".into(),
            paths: vec!["secrets/**".into()],
            members: vec!["ana".into(), "ci".into()],
        })
        .unwrap();
        let (dir, root) = plain_dir();
        write(&root, ".sops.yaml", &sops_yaml(&k, &[]));
        write(
            &root,
            "secrets/a.yaml",
            &encrypt_for_keys(
                Format::Yaml,
                SRC,
                &Rules::sops_default(),
                &[ana_age, ci.to_public().to_string()],
            ),
        );
        Team2 { _dir: dir, root }
    }

    fn as_person<T>(&self, seed: u8, f: impl FnOnce(&mut Ctx) -> Result<T, Error>) -> T {
        let ws = Workspace::find(&self.root).unwrap();
        assert!(!ws.in_git);
        let mut unlock = unlock_for(seed);
        let mut prompt = NoPrompt;
        let mut ctx = Ctx {
            ws: &ws,
            unlock: &mut unlock,
            prompt: &mut prompt,
            key: None,
            now: time::OffsetDateTime::UNIX_EPOCH,
            sops: &mut LazySops::ready(common::sops()),
        };
        f(&mut ctx).unwrap()
    }

    fn klavo(&self) -> Klavo {
        let text = std::fs::read_to_string(self.root.join(".sops.yaml")).unwrap();
        SopsYaml::parse(&text).unwrap().klavo().unwrap().clone()
    }

    /// ben's age key, as his entry lists it.
    fn ben(&self) -> Identity {
        let k = self.klavo();
        let ben = k.people.iter().find(|p| p.name == "ben").unwrap();
        let id = derived(2, ben.salt.as_ref().unwrap());
        assert_eq!(id.to_public().to_string(), ben.age);
        id
    }

    fn reads(&self, id: &Identity) -> bool {
        match try_decrypt(&self.root.join("secrets/a.yaml"), id) {
            Ok(text) => text == SRC,
            Err(SopsFailure::NotARecipient) => false,
            Err(e) => panic!("{e}"),
        }
    }

    fn sync(&self) {
        let synced = self.as_person(1, |ctx| {
            let plan = ops::plan(ctx, false)?;
            ops::apply(ctx, &plan, true, false)
        });
        assert_eq!(synced.written, ["secrets/a.yaml"]);
        assert!(synced.published.unwrap().no_repo);
    }
}

#[test]
fn people_onboard_grant_revoke_and_sync_without_git() {
    let team = Team2::new();

    let groups = ["default".to_string()];
    let onboarded = team.as_person(2, |ctx| {
        ops::onboard(ctx, &groups, Some("ben"), false, false)
    });
    assert!(onboarded.changed.published.no_repo);
    let (text, failed) = render::onboarded(&onboarded);
    assert!(!failed);
    assert!(text.contains("nothing was committed"), "{text}");
    assert!(!text.contains("branch"), "{text}");
    let ben = team.ben();
    assert!(!team.reads(&ben));

    team.sync();
    assert!(team.reads(&ben));

    let revoked = team.as_person(1, |ctx| ops::revoke(ctx, "ben", &groups, false));
    assert!(revoked.published.no_repo);
    team.sync();
    assert!(!team.reads(&ben));

    let granted = team.as_person(1, |ctx| ops::grant(ctx, "ben", &groups, false));
    assert!(granted.published.no_repo);
    team.sync();
    assert!(team.reads(&ben));

    assert!(!team.root.join(".git").exists());
}

#[test]
fn init_starts_a_team_in_the_current_folder() {
    let (_dir, root) = plain_dir();
    std::fs::create_dir(root.join("app")).unwrap();
    let ws = Workspace::find(&root.join("app")).unwrap();
    let mut unlock = unlock_for(1);
    let mut prompt = NoPrompt;
    let mut ctx = Ctx {
        ws: &ws,
        unlock: &mut unlock,
        prompt: &mut prompt,
        key: None,
        now: time::OffsetDateTime::UNIX_EPOCH,
        sops: &mut LazySops::ready(common::sops()),
    };
    let changed = ops::init(&mut ctx, Some("ana"), false).unwrap();
    assert!(changed.published.no_repo);
    assert!(root.join("app/.sops.yaml").is_file());
    assert!(!root.join("app/.git").exists() && !root.join(".git").exists());
    let ws = Workspace::find(&root.join("app")).unwrap();
    assert_eq!(ws.config_dir, root.join("app"));
    assert!(ws.load().unwrap().unwrap().klavo().is_some());
}
