//! sops follows the `.sops.yaml` Klavo writes. Runs only with
//! `KLAVO_LIVE_SOPS=1` and `sops` on the PATH.

mod common;

use age::secrecy::ExposeSecret;
use age::x25519::Identity;
use common::repo::TempRepo;
use klavo::config::{Group, Klavo, Machine, SopsYaml};
use klavo_sops::{Format, SopsFile};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

fn recipient() -> String {
    age::x25519::Identity::generate().to_public().to_string()
}

fn sops_recipients(dir: &Path, file: &str) -> BTreeSet<String> {
    let out = Command::new("sops")
        .args(["encrypt", file])
        .current_dir(dir)
        .output()
        .expect("sops must be on the PATH");
    assert!(
        out.status.success(),
        "sops encrypt {file} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    SopsFile::parse(Format::Yaml, &text)
        .unwrap()
        .recipients()
        .into_iter()
        .collect()
}

#[test]
fn sops_follows_generated_rules() {
    if std::env::var("KLAVO_LIVE_SOPS").as_deref() != Ok("1") {
        eprintln!("skipped: set KLAVO_LIVE_SOPS=1 to run against the sops binary");
        return;
    }
    let (m1, m2, m3, other) = (recipient(), recipient(), recipient(), recipient());
    let mut k = Klavo::new();
    for (name, age) in [("m1", &m1), ("m2", &m2), ("m3", &m3)] {
        k.add_machine(Machine {
            name: name.into(),
            age: age.clone(),
        })
        .unwrap();
    }
    k.add_group(Group {
        name: "staging".into(),
        paths: vec!["secrets/staging/**".into()],
        members: vec!["m1".into(), "m2".into()],
    })
    .unwrap();
    k.add_group(Group {
        name: "ops".into(),
        paths: vec!["deploy/*.yaml".into()],
        members: vec!["m3".into()],
    })
    .unwrap();

    let dir = std::env::temp_dir().join(format!("klavo-live-config-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["secrets/staging/deep", "deploy/sub", "other"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    let start = format!("# everything else\ncreation_rules:\n  - age: {other}\n");
    let config = SopsYaml::parse(&start).unwrap().with_klavo(&k).unwrap();
    std::fs::write(dir.join(".sops.yaml"), &config).unwrap();
    let files = [
        ("secrets/staging/a.yaml", vec![&m1, &m2]),
        ("secrets/staging/deep/b.yaml", vec![&m1, &m2]),
        ("deploy/c.yaml", vec![&m3]),
        ("deploy/sub/e.yaml", vec![&other]),
        ("other/d.yaml", vec![&other]),
    ];
    for (file, expected) in files {
        std::fs::write(dir.join(file), "password: hunter2\n").unwrap();
        let expected: BTreeSet<String> = expected.into_iter().cloned().collect();
        assert_eq!(
            sops_recipients(&dir, file),
            expected,
            "{file}\n--- .sops.yaml ---\n{config}"
        );
    }
}

/// Runs `klavo` in machine mode with `key` as the only key it can use.
fn klavo(repo: &TempRepo, home: &Path, key: &Identity, args: &[&str], stdin: &str) -> String {
    use std::io::Write;
    use std::process::Stdio;
    let cli_sops = common::klavo_home_for_cli();
    let mut child = Command::new(env!("CARGO_BIN_EXE_klavo"))
        .args(args)
        .current_dir(repo.path())
        .env("HOME", home)
        .env("KLAVO_AGE_KEY", key.to_string().expose_secret())
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPS_AGE_KEY_FILE")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("KLAVO_SOPS")
        .env_remove("KLAVO_SOPS_MIRROR")
        .env(cli_sops.0, cli_sops.1)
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
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "klavo {args:?} failed:\n{all}");
    all
}

/// `sops <args>` in `dir`, with `key` as the age key. Returns stdout and
/// stderr together.
fn sops(dir: &Path, key: &Identity, args: &[&str]) -> String {
    let out = Command::new("sops")
        .args(args)
        .current_dir(dir)
        .env("SOPS_AGE_KEY", key.to_string().expose_secret())
        .env_remove("SOPS_AGE_KEY_FILE")
        .output()
        .expect("sops must be on the PATH");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "sops {args:?} failed:\n{all}");
    all
}

#[test]
fn sops_decrypts_what_klavo_syncs() {
    if std::env::var("KLAVO_LIVE_SOPS").as_deref() != Ok("1") {
        eprintln!("skipped: set KLAVO_LIVE_SOPS=1 to run against the sops binary");
        return;
    }
    let (ci, ops) = (Identity::generate(), Identity::generate());
    let mut k = Klavo::new();
    k.add_machine(Machine {
        name: "ci".into(),
        age: ci.to_public().to_string(),
    })
    .unwrap();
    k.add_group(Group {
        name: "staging".into(),
        paths: vec!["secrets/**".into()],
        members: vec!["ci".into()],
    })
    .unwrap();
    let repo = TempRepo::new();
    repo.write(".sops.yaml", &SopsYaml::new_file(&k).unwrap());
    let home = tempfile::tempdir().unwrap();

    let files = [
        ("secrets/app.yaml", "TOKEN", "yaml-s3cret-1"),
        ("secrets/app.json", "TOKEN", "json-s3cret-2"),
        ("secrets/app.env", "TOKEN", "env-s3cret-3"),
    ];
    for (file, name, value) in files {
        klavo(&repo, home.path(), &ci, &["set", file, name], value);
    }
    klavo(
        &repo,
        home.path(),
        &ci,
        &[
            "machine",
            "add",
            "ops",
            "--age",
            &ops.to_public().to_string(),
            "-g",
            "staging",
            "--no-commit",
        ],
        "",
    );
    klavo(
        &repo,
        home.path(),
        &ci,
        &["sync", "--yes", "--no-commit"],
        "",
    );

    for key in [&ci, &ops] {
        for (file, _, value) in files {
            let plain = sops(repo.path(), key, &["decrypt", file]);
            assert!(plain.contains(value), "{file} decrypted to:\n{plain}");
        }
    }
    for (file, _, _) in files {
        // `updatekeys` rewrites the file only if the rule's recipients
        // differ from the file's: sops must see the same set Klavo wrote.
        let before = std::fs::read(repo.path().join(file)).unwrap();
        let said = sops(repo.path(), &ci, &["updatekeys", "--yes", file]);
        assert!(said.contains("already up to date"), "{file}: {said}");
        let after = std::fs::read(repo.path().join(file)).unwrap();
        assert_eq!(before, after, "sops updatekeys changed {file}");
    }
}

/// sops stores a file it has no format for (`.key`) whole, in its binary
/// format; Klavo can't re-encrypt that, and `status` says so.
#[test]
fn status_flags_files_sops_stores_whole() {
    if std::env::var("KLAVO_LIVE_SOPS").as_deref() != Ok("1") {
        eprintln!("skipped: set KLAVO_LIVE_SOPS=1 to run against the sops binary");
        return;
    }
    let ci = Identity::generate();
    let mut k = Klavo::new();
    k.add_machine(Machine {
        name: "ci".into(),
        age: ci.to_public().to_string(),
    })
    .unwrap();
    k.add_group(Group {
        name: "staging".into(),
        paths: vec!["secrets/**".into()],
        members: vec!["ci".into()],
    })
    .unwrap();
    let repo = TempRepo::new();
    repo.write(".sops.yaml", &SopsYaml::new_file(&k).unwrap());
    repo.write("secrets/tls.key", "-----BEGIN PRIVATE KEY-----\nabc\n");
    sops(repo.path(), &ci, &["encrypt", "-i", "secrets/tls.key"]);
    let home = tempfile::tempdir().unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_klavo"))
        .arg("status")
        .current_dir(repo.path())
        .env("HOME", home.path())
        .env("KLAVO_AGE_KEY", ci.to_string().expose_secret())
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SOPS_AGE_KEY")
        .env_remove("SOPS_AGE_KEY_FILE")
        .env_remove("XDG_CONFIG_HOME")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{stdout}");
    assert!(
        stdout.contains("uses a format Klavo 0.1 can't re-encrypt\n    secrets/tls.key"),
        "{stdout}"
    );
}
