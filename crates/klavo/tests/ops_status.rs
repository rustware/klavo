mod common;

use common::repo::TempRepo;
use common::secrets::{Team, encrypt_for_keys, sops_yaml, team};
use klavo::config::{Group, SopsYaml};
use klavo::ops::{self, Ctx, Status, VarChange, VarChanges};
use klavo::prompt::NoPrompt;
use klavo::sops::LazySops;
use klavo::sops::format::{Format, Rules};
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;

/// ana and ci; `staging` (`secrets/staging/**`) and `prod`
/// (`secrets/prod/**`), both for ana and ci. `.sops.yaml` is committed on
/// `main`.
struct Fx {
    repo: TempRepo,
    keys: Vec<String>,
    config: String,
}

impl Fx {
    fn new() -> Fx {
        let mut t = team();
        t.klavo
            .add_group(Group {
                name: "prod".into(),
                paths: vec!["secrets/prod/**".into()],
                members: vec!["ana".into(), "ci".into()],
            })
            .unwrap();
        let fx = Fx {
            repo: TempRepo::new(),
            keys: vec![Team::pub_of(&t.ana), Team::pub_of(&t.ci)],
            config: sops_yaml(&t.klavo, &[]),
        };
        fx.repo.write(".sops.yaml", &fx.config);
        fx.commit("config");
        fx
    }

    /// Writes `src` encrypted for the group, in the format its name gives.
    fn put(&self, path: &str, src: &str) {
        let format = Format::from_path(std::path::Path::new(path));
        self.repo.write(
            path,
            &encrypt_for_keys(format, src, &Rules::sops_default(), &self.keys),
        );
    }

    fn commit(&self, message: &str) {
        self.repo.git(&["add", "-A"]);
        self.repo.git(&["commit", "-m", message]);
    }

    fn status(&self) -> Status {
        status_in(self.repo.path())
    }
}

fn status_in(dir: &std::path::Path) -> Status {
    let ws = Workspace::find(dir).unwrap();
    let mut unlock = Unlock::new(vec![], vec![], vec![], false);
    let mut prompt = NoPrompt;
    let mut sops = LazySops::ready(common::sops());
    let mut ctx = Ctx {
        ws: &ws,
        unlock: &mut unlock,
        prompt: &mut prompt,
        key: None,
        now: time::OffsetDateTime::UNIX_EPOCH,
        sops: &mut sops,
    };
    ops::status(&mut ctx).unwrap()
}

fn change(group: &str, added: &[&str], removed: &[&str]) -> VarChange {
    VarChange {
        group: group.into(),
        added: added.iter().map(|s| s.to_string()).collect(),
        removed: removed.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn status_names_variables_a_branch_adds_and_removes() {
    let fx = Fx::new();
    fx.put("secrets/prod/a.env", "A=1\nB=2\n");
    fx.put("secrets/staging/s.env", "S=1\n");
    fx.commit("secrets");
    fx.repo.git(&["checkout", "-b", "feature"]);
    fx.put("secrets/prod/a.env", "A=1\nC=3\n");
    fx.put("secrets/prod/b.yaml", "D: 4\n");
    fx.commit("more");

    let st = fx.status();
    assert_eq!(
        st.var_changes,
        Some(VarChanges {
            since: "`main`".into(),
            groups: vec![change("prod", &["C", "D"], &["B"])],
        })
    );
    // Information only.
    assert!(!st.needs_attention());
}

#[test]
fn moving_a_variable_between_files_of_a_group_is_no_change() {
    let fx = Fx::new();
    fx.put("secrets/prod/a.env", "A=1\nB=2\n");
    fx.put("secrets/prod/b.env", "C=3\n");
    fx.commit("secrets");
    fx.repo.git(&["checkout", "-b", "feature"]);
    // `B` moves to b.env; `C` is in both files now and counts once.
    fx.put("secrets/prod/a.env", "A=1\nC=3\n");
    fx.put("secrets/prod/b.env", "B=2\nC=3\n");
    fx.commit("moved");

    assert_eq!(
        fx.status().var_changes,
        Some(VarChanges {
            since: "`main`".into(),
            groups: vec![],
        })
    );
}

#[test]
fn without_a_branch_base_uncommitted_changes_are_compared_to_the_last_commit() {
    let fx = Fx::new();
    fx.put("secrets/staging/a.yaml", "A: 1\n");
    fx.commit("secrets");
    fx.put("secrets/staging/a.yaml", "A: 1\nNEW: 2\n");

    assert_eq!(
        fx.status().var_changes,
        Some(VarChanges {
            since: "the last commit".into(),
            groups: vec![change("staging", &["NEW"], &[])],
        })
    );
}

#[test]
fn a_branch_without_its_own_commits_compares_with_the_last_commit() {
    let fx = Fx::new();
    fx.put("secrets/prod/a.env", "A=1\n");
    fx.commit("secrets");
    fx.repo.git(&["checkout", "-b", "feature"]);
    fx.put("secrets/prod/a.env", "A=1\nB=2\n");

    let v = fx.status().var_changes.unwrap();
    assert_eq!(v.since, "the last commit");
    assert_eq!(v.groups, vec![change("prod", &["B"], &[])]);
}

#[test]
fn no_git_means_no_variable_block() {
    // Before the first commit there is nothing to compare with, and
    // `status` works as before.
    let dir = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(dir.path()).unwrap();
    let fx = Fx::new();
    std::fs::write(root.join(".sops.yaml"), &fx.config).unwrap();
    std::process::Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(&root)
        .status()
        .unwrap();
    std::fs::create_dir_all(root.join("secrets/prod")).unwrap();
    std::fs::write(
        root.join("secrets/prod/a.env"),
        encrypt_for_keys(Format::Dotenv, "A=1\n", &Rules::sops_default(), &fx.keys),
    )
    .unwrap();
    let st = status_in(&root);
    assert_eq!(st.files.len(), 1);
    assert_eq!(st.var_changes, None);

    // Outside a git repository there is no base either.
    let plain = tempfile::tempdir().unwrap();
    let plain = dunce::canonicalize(plain.path()).unwrap();
    let ws = Workspace {
        root: plain.clone(),
        config_dir: plain,
        in_git: false,
    };
    let cfg = SopsYaml::parse(&fx.config).unwrap();
    assert_eq!(ops::var_changes(&ws, &cfg, &st.files), None);
}

#[cfg(unix)]
#[test]
fn links_are_never_read_for_variable_names() {
    let fx = Fx::new();
    fx.put("elsewhere/x.env", "LINKED=1\n");
    fx.put("elsewhere/y.env", "ALSO_LINKED=1\n");
    std::fs::create_dir_all(fx.repo.path().join("secrets/prod")).unwrap();
    std::os::unix::fs::symlink(
        "../../elsewhere/x.env",
        fx.repo.path().join("secrets/prod/link.env"),
    )
    .unwrap();
    fx.commit("linked");
    fx.repo.git(&["checkout", "-b", "feature"]);
    // The committed link was never read, so its names are new here.
    std::fs::remove_file(fx.repo.path().join("secrets/prod/link.env")).unwrap();
    fx.put("secrets/prod/link.env", "LINKED=1\n");
    // A link added now isn't read either.
    std::os::unix::fs::symlink(
        "../../elsewhere/y.env",
        fx.repo.path().join("secrets/prod/new.env"),
    )
    .unwrap();
    fx.commit("unlinked");

    let v = fx.status().var_changes.unwrap();
    assert_eq!(v.groups, vec![change("prod", &["LINKED"], &[])]);
}

#[test]
fn files_klavo_cant_read_count_for_nothing() {
    let fx = Fx::new();
    fx.put("secrets/prod/a.env", "A=1\n");
    fx.commit("secrets");
    fx.repo.git(&["checkout", "-b", "feature"]);
    // Plaintext, broken and other formats are never variables.
    fx.repo.write("secrets/prod/plain.env", "P=1\n");
    fx.repo.write("secrets/prod/broken.yaml", "a: [\n");
    fx.repo.write("secrets/prod/notes.txt", "N=1\n");
    fx.commit("junk");

    let v = fx.status().var_changes.unwrap();
    assert_eq!(v.groups, vec![]);
}

#[test]
fn a_committed_file_klavo_cant_judge_is_left_out_of_the_comparison() {
    let fx = Fx::new();
    fx.put("secrets/prod/a.env", "A=1\n");
    fx.put("secrets/prod/b.env", "B=1\n");
    fx.commit("secrets");
    fx.repo.git(&["checkout", "-b", "feature"]);
    fx.repo
        .git(&["rm", "-q", "secrets/prod/a.env", "secrets/prod/b.env"]);
    fx.commit("removed");
    // A rule whose regex doesn't compile, before the groups' rules: the
    // committed files can't be judged. The scan has no file to judge.
    let config = fx.config.replacen(
        "creation_rules:\n",
        &format!(
            "creation_rules:\n  - path_regex: \"(\"\n    age: {}\n",
            fx.keys[0]
        ),
        1,
    );
    assert_ne!(config, fx.config);
    fx.repo.write(".sops.yaml", &config);

    assert_eq!(
        fx.status().var_changes,
        Some(VarChanges {
            since: "`main`".into(),
            groups: vec![],
        })
    );
}
