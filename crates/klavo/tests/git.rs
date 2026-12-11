mod common;

use common::repo::TempRepo;
use klavo::git::{Base, Change, Git, pr_link};
use klavo::workspace::Workspace;

fn change(on_current_branch: bool) -> Change {
    Change {
        action: "grant".into(),
        name: "ben-staging".into(),
        message: "Grant ben access to staging".into(),
        paths: vec![".sops.yaml".into()],
        on_current_branch,
        no_commit: false,
    }
}

fn setup() -> (TempRepo, Workspace) {
    let repo = TempRepo::new();
    repo.write(".sops.yaml", "creation_rules: []\n");
    repo.git(&["add", ".sops.yaml"]);
    repo.git(&["commit", "-m", "add sops config"]);
    repo.git(&["push"]);
    let ws = Workspace::find(repo.path()).unwrap();
    (repo, ws)
}

#[test]
fn dirty_paths() {
    let (repo, ws) = setup();
    let git = Git::new(&ws);
    assert!(git.dirty(&[".sops.yaml".into()]).unwrap().is_empty());
    repo.write(".sops.yaml", "creation_rules: []\n# changed\n");
    repo.write("README.md", "changed\n");
    assert_eq!(
        git.dirty(&[".sops.yaml".into()]).unwrap(),
        vec![".sops.yaml".to_string()]
    );
    // Staged and untracked changes count too.
    repo.git(&["add", ".sops.yaml"]);
    repo.write("secrets/new.env", "A=1\n");
    let dirty = git.dirty(&[".sops.yaml".into(), "secrets".into()]).unwrap();
    assert_eq!(
        dirty,
        vec![".sops.yaml".to_string(), "secrets/new.env".to_string()]
    );
    assert!(git.dirty(&[]).unwrap().is_empty());
}

#[test]
fn dirty_paths_are_relative_to_the_config_dir() {
    let repo = TempRepo::new();
    repo.write("infra/.sops.yaml", "creation_rules: []\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "infra"]);
    repo.write("infra/.sops.yaml", "creation_rules: []\n# x\n");
    let ws = Workspace::find(&repo.path().join("infra")).unwrap();
    assert_eq!(
        Git::new(&ws).dirty(&[".sops.yaml".into()]).unwrap(),
        vec![".sops.yaml".to_string()]
    );
}

#[test]
fn branches() {
    let (repo, ws) = setup();
    let git = Git::new(&ws);
    assert_eq!(git.current_branch().unwrap().as_deref(), Some("main"));
    assert_eq!(git.default_branch().unwrap(), "main");
    repo.git(&["checkout", "--detach"]);
    assert_eq!(git.current_branch().unwrap(), None);
}

#[test]
fn publish_creates_branch_commits_only_paths_and_pushes() {
    let (repo, ws) = setup();
    let git = Git::new(&ws);
    repo.write("unrelated.txt", "staged\n");
    repo.git(&["add", "unrelated.txt"]);
    repo.write(".sops.yaml", "creation_rules: []\n# grant\n");

    let published = git.publish(&change(false)).unwrap();
    assert_eq!(published.branch.as_deref(), Some("klavo/grant-ben-staging"));
    assert!(published.pushed);
    assert_eq!(published.push_error, None);
    assert_eq!(
        published.link, None,
        "a local path has no pull request page"
    );

    assert_eq!(
        repo.git(&["rev-parse", "--abbrev-ref", "HEAD"]).trim(),
        "klavo/grant-ben-staging"
    );
    assert_eq!(
        repo.git(&["show", "--name-only", "--format=", "HEAD"])
            .trim(),
        ".sops.yaml"
    );
    assert_eq!(
        repo.git(&["diff", "--cached", "--name-only"]).trim(),
        "unrelated.txt"
    );
    assert!(
        repo.origin_git(&["branch", "--list"])
            .contains("klavo/grant-ben-staging")
    );

    // A second run finds the name taken.
    repo.write(".sops.yaml", "creation_rules: []\n# grant again\n");
    let published = git.publish(&change(false)).unwrap();
    assert_eq!(
        published.branch.as_deref(),
        Some("klavo/grant-ben-staging-2")
    );
    assert!(published.pushed);
}

#[test]
fn publish_commits_a_new_untracked_file() {
    let (repo, ws) = setup();
    let git = Git::new(&ws);
    repo.write("secrets/new.env", "A=1\n");
    let mut c = change(false);
    c.paths = vec!["secrets/new.env".into()];
    git.publish(&c).unwrap();
    assert_eq!(
        repo.git(&["show", "--name-only", "--format=", "HEAD"])
            .trim(),
        "secrets/new.env"
    );
}

#[test]
fn publish_on_current_branch() {
    let (repo, ws) = setup();
    let git = Git::new(&ws);
    repo.git(&["checkout", "-b", "feature"]);
    repo.git(&["push", "-u", "origin", "feature"]);
    repo.write(".sops.yaml", "creation_rules: []\n# grant\n");
    let published = git.publish(&change(true)).unwrap();
    assert_eq!(published.branch.as_deref(), Some("feature"));
    assert!(published.pushed);
    assert_eq!(
        repo.git(&["rev-parse", "--abbrev-ref", "HEAD"]).trim(),
        "feature"
    );
    assert!(!repo.git(&["branch", "--list", "klavo/*"]).contains("klavo"));
    assert_eq!(
        repo.git(&["rev-parse", "HEAD"]),
        repo.origin_git(&["rev-parse", "feature"])
    );
}

#[test]
fn publish_on_current_branch_without_upstream_sets_it() {
    let (repo, ws) = setup();
    let git = Git::new(&ws);
    repo.git(&["checkout", "-b", "feature"]);
    repo.write(".sops.yaml", "creation_rules: []\n# grant\n");
    let published = git.publish(&change(true)).unwrap();
    assert!(published.pushed, "{:?}", published.push_error);
    assert!(repo.origin_git(&["branch", "--list"]).contains("feature"));
}

#[test]
fn publish_without_origin() {
    let (repo, ws) = setup();
    repo.git(&["remote", "remove", "origin"]);
    repo.write(".sops.yaml", "creation_rules: []\n# grant\n");
    let published = Git::new(&ws).publish(&change(false)).unwrap();
    assert_eq!(published.branch.as_deref(), Some("klavo/grant-ben-staging"));
    assert!(!published.pushed);
    assert_eq!(published.push_error, None);
    assert_eq!(published.link, None);
    assert_eq!(
        repo.git(&["show", "--name-only", "--format=", "HEAD"])
            .trim(),
        ".sops.yaml"
    );
}

#[test]
fn publish_keeps_the_commit_when_the_push_fails() {
    let (repo, ws) = setup();
    let missing = repo.path().join("nowhere.git");
    repo.git(&["remote", "set-url", "origin", missing.to_str().unwrap()]);
    repo.write(".sops.yaml", "creation_rules: []\n# grant\n");
    let published = Git::new(&ws).publish(&change(false)).unwrap();
    assert!(!published.pushed);
    assert!(published.push_error.is_some());
    assert_eq!(published.link, None);
    assert_eq!(
        repo.git(&["show", "--name-only", "--format=", "HEAD"])
            .trim(),
        ".sops.yaml"
    );
}

#[test]
fn publish_without_commit_changes_nothing() {
    let (repo, ws) = setup();
    repo.write(".sops.yaml", "creation_rules: []\n# grant\n");
    let mut c = change(false);
    c.no_commit = true;
    let published = Git::new(&ws).publish(&c).unwrap();
    assert_eq!(published.branch, None);
    assert!(!published.pushed);
    assert_eq!(
        repo.git(&["rev-parse", "--abbrev-ref", "HEAD"]).trim(),
        "main"
    );
    assert_eq!(repo.git(&["log", "--oneline"]).lines().count(), 2);
}

#[test]
fn pr_links() {
    assert_eq!(
        pr_link("git@github.com:rustware/klavo.git", "klavo/onboard-ben").as_deref(),
        Some("https://github.com/rustware/klavo/pull/new/klavo/onboard-ben")
    );
    assert_eq!(
        pr_link("https://github.com/rustware/klavo", "klavo/x").as_deref(),
        Some("https://github.com/rustware/klavo/pull/new/klavo/x")
    );
    assert_eq!(
        pr_link("https://gitlab.com/g/sub/r.git", "klavo/x").as_deref(),
        Some(
            "https://gitlab.com/g/sub/r/-/merge_requests/new?merge_request%5Bsource_branch%5D=klavo%2Fx"
        )
    );
    assert_eq!(
        pr_link("ssh://git@bitbucket.org/o/r.git", "klavo/x").as_deref(),
        Some("https://bitbucket.org/o/r/pull-requests/new?source=klavo%2Fx")
    );
    assert_eq!(
        pr_link("ssh://git@github.com:22/o/r.git", "b").as_deref(),
        Some("https://github.com/o/r/pull/new/b")
    );
    assert_eq!(
        pr_link("https://user@github.com/o/r.git/", "b").as_deref(),
        Some("https://github.com/o/r/pull/new/b")
    );
    assert_eq!(pr_link("https://git.example.com/o/r.git", "b"), None);
    assert_eq!(pr_link("https://github.com/only-owner", "b"), None);
    assert_eq!(pr_link("/some/local/path.git", "b"), None);
}

#[test]
fn publish_with_nothing_to_commit_says_so_and_makes_no_branch() {
    let (repo, ws) = setup();
    let err = Git::new(&ws).publish(&change(false)).unwrap_err();
    let text = err.to_string();
    assert!(text.contains("no changes"), "{text}");
    assert!(text.contains(".sops.yaml"), "{text}");
    assert_eq!(
        repo.git(&["rev-parse", "--abbrev-ref", "HEAD"]).trim(),
        "main"
    );
    assert!(repo.git(&["branch", "--list", "klavo/*"]).trim().is_empty());
}

#[test]
fn publish_avoids_branch_names_taken_on_origin() {
    let (repo, ws) = setup();
    repo.git(&["push", "origin", "main:refs/heads/klavo/grant-ben-staging"]);
    repo.git(&["fetch", "origin"]);
    assert!(repo.git(&["branch", "--list", "klavo/*"]).trim().is_empty());
    repo.write(".sops.yaml", "creation_rules: []\n# grant\n");
    let published = Git::new(&ws).publish(&change(false)).unwrap();
    assert_eq!(
        published.branch.as_deref(),
        Some("klavo/grant-ben-staging-2")
    );
    assert!(published.pushed, "{:?}", published.push_error);
}

#[test]
fn base_is_where_the_branch_left_the_default_branch() {
    let (repo, ws) = setup();
    let git = Git::new(&ws);
    let head = || repo.git(&["rev-parse", "HEAD"]).trim().to_string();
    // On the default branch: HEAD itself.
    let on_main = head();
    assert_eq!(
        git.base().unwrap(),
        Some(Base {
            commit: on_main.clone(),
            branch: None,
        })
    );
    repo.git(&["checkout", "-b", "feature"]);
    // A branch without commits of its own: HEAD too.
    assert_eq!(git.base().unwrap().unwrap().branch, None);
    repo.write("a.txt", "a\n");
    repo.git(&["add", "a.txt"]);
    repo.git(&["commit", "-m", "a"]);
    assert_eq!(
        git.base().unwrap(),
        Some(Base {
            commit: on_main.clone(),
            branch: Some("main".into()),
        })
    );
    // Only `origin` has the default branch.
    repo.git(&["branch", "-D", "main"]);
    assert_eq!(
        git.base().unwrap(),
        Some(Base {
            commit: on_main,
            branch: Some("main".into()),
        })
    );
}

#[test]
fn an_empty_repository_has_no_base() {
    // Keeps git away from the machine's settings.
    let _repo = TempRepo::new();
    let dir = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(dir.path()).unwrap();
    std::process::Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(&root)
        .status()
        .unwrap();
    let ws = Workspace::find(&root).unwrap();
    assert_eq!(Git::new(&ws).base().unwrap(), None);
}

#[test]
fn files_at_a_commit_are_relative_to_the_config_dir_and_never_links() {
    let repo = TempRepo::new();
    repo.write("infra/.sops.yaml", "creation_rules: []\n");
    repo.write("infra/secrets/a.env", "A=1\n");
    repo.write("outside.txt", "x\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "infra"]);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("a.env", repo.path().join("infra/secrets/link.env")).unwrap();
        std::os::unix::fs::symlink("secrets", repo.path().join("infra/dir")).unwrap();
        repo.git(&["add", "."]);
        repo.git(&["commit", "-m", "links"]);
    }
    let commit = repo.git(&["rev-parse", "HEAD"]).trim().to_string();
    // Changes after the commit don't count.
    repo.write("infra/secrets/a.env", "A=2\n");
    let ws = Workspace::find(&repo.path().join("infra")).unwrap();
    let git = Git::new(&ws);
    let files = git.files_at(&commit).unwrap();
    let paths: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, [".sops.yaml", "secrets/a.env"]);
    assert_eq!(
        git.blob_text(&files[1].blob).unwrap().as_deref(),
        Some("A=1\n")
    );
}
