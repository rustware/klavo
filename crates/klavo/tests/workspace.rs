mod common;

use common::repo::TempRepo;
use klavo::Error;
use klavo::workspace::Workspace;

#[test]
fn config_dir_is_nearest_sops_yaml() {
    let repo = TempRepo::new();
    repo.write("infra/.sops.yaml", "creation_rules: []\n");
    repo.write("infra/secrets/a.yaml", "a: 1\n");
    repo.write("other.yaml", "b: 2\n");
    let root = dunce::canonicalize(repo.path()).unwrap();

    let ws = Workspace::find(&root.join("infra/secrets")).unwrap();
    assert_eq!(ws.root, root);
    assert_eq!(ws.config_dir, root.join("infra"));
    let files = ws.files().unwrap();
    assert!(files.contains(&"secrets/a.yaml".to_string()), "{files:?}");
    assert!(!files.iter().any(|f| f.starts_with("infra/")), "{files:?}");
    assert!(!files.contains(&"other.yaml".to_string()), "{files:?}");

    let ws = Workspace::find(repo.path()).unwrap();
    assert_eq!(ws.config_dir, root);
}

/// A plain folder, outside any git repository.
fn plain_dir() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dunce::canonicalize(dir.path()).unwrap();
    (dir, path)
}

fn write(dir: &std::path::Path, rel: &str, text: &str) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn without_git_the_nearest_sops_yaml_is_the_workspace() {
    let (_dir, root) = plain_dir();
    write(&root, "infra/.sops.yaml", "creation_rules: []\n");
    write(&root, "infra/secrets/a.yaml", "a: 1\n");
    write(&root, "other.yaml", "b: 2\n");

    let ws = Workspace::find(&root.join("infra/secrets")).unwrap();
    assert!(!ws.in_git);
    assert_eq!(ws.root, root.join("infra"));
    assert_eq!(ws.config_dir, root.join("infra"));
    assert!(ws.load().unwrap().is_some());
    assert_eq!(ws.files().unwrap(), [".sops.yaml", "secrets/a.yaml"]);
}

#[test]
fn without_git_or_sops_yaml_the_current_folder_is_the_workspace() {
    let (_dir, root) = plain_dir();
    std::fs::create_dir(root.join("sub")).unwrap();
    let ws = Workspace::find(&root.join("sub")).unwrap();
    assert!(!ws.in_git);
    assert_eq!(ws.config_dir, root.join("sub"));
    assert!(ws.load().unwrap().is_none());
}

#[test]
fn without_git_files_skip_hidden_folders_but_not_hidden_files() {
    let (_dir, root) = plain_dir();
    write(&root, ".sops.yaml", "creation_rules: []\n");
    write(&root, ".env", "A=1\n");
    write(&root, "secrets/b.env", "B=2\n");
    write(&root, "secrets/odd név.env", "C=3\n");
    write(&root, "secrets/.hidden/c.env", "C=3\n");
    write(&root, ".git/config", "[core]\n");
    write(&root, ".venv/x.yaml", "x: 1\n");
    let ws = Workspace::find(&root).unwrap();
    assert!(!ws.in_git);
    assert_eq!(
        ws.files().unwrap(),
        [".env", ".sops.yaml", "secrets/b.env", "secrets/odd név.env"]
    );
}

#[cfg(unix)]
#[test]
fn without_git_files_list_linked_files_and_never_enter_linked_folders() {
    let (_dir, root) = plain_dir();
    let (_outside, elsewhere) = plain_dir();
    write(&elsewhere, "far.env", "F=1\n");
    write(&root, ".sops.yaml", "creation_rules: []\n");
    write(&root, "secrets/a.env", "A=1\n");
    std::os::unix::fs::symlink(&elsewhere, root.join("secrets/linked")).unwrap();
    std::os::unix::fs::symlink(root.join("secrets/a.env"), root.join("secrets/b.env")).unwrap();
    std::os::unix::fs::symlink(root.join("gone"), root.join("secrets/dangling")).unwrap();
    // A loop would never end if links were followed.
    std::os::unix::fs::symlink(&root, root.join("secrets/loop")).unwrap();
    let ws = Workspace::find(&root).unwrap();
    assert_eq!(
        ws.files().unwrap(),
        [".sops.yaml", "secrets/a.env", "secrets/b.env"]
    );
}

#[test]
fn in_a_repository_the_workspace_uses_git() {
    let repo = TempRepo::new();
    assert!(Workspace::find(repo.path()).unwrap().in_git);
}

#[test]
fn load_is_none_without_a_file() {
    let repo = TempRepo::new();
    let ws = Workspace::find(repo.path()).unwrap();
    assert!(ws.load().unwrap().is_none());
    assert!(ws.read(".sops.yaml").unwrap().is_none());
    repo.write(".sops.yaml", "creation_rules: []\n");
    assert!(ws.load().unwrap().is_some());
    assert_eq!(
        ws.read(".sops.yaml").unwrap().as_deref(),
        Some("creation_rules: []\n")
    );
}

#[test]
fn files_skip_ignored() {
    let repo = TempRepo::new();
    repo.write(".gitignore", "secrets/local.env\n");
    repo.write("secrets/local.env", "A=1\n");
    repo.write("secrets/new.env", "B=2\n");
    repo.write("secrets/odd név.env", "C=3\n");
    let ws = Workspace::find(repo.path()).unwrap();
    let files = ws.files().unwrap();
    assert!(
        !files.contains(&"secrets/local.env".to_string()),
        "{files:?}"
    );
    assert!(files.contains(&"secrets/new.env".to_string()), "{files:?}");
    assert!(
        files.contains(&"secrets/odd név.env".to_string()),
        "{files:?}"
    );
    let mut sorted = files.clone();
    sorted.sort();
    assert_eq!(files, sorted);
}

#[test]
fn deleted_tracked_files_are_not_listed() {
    let repo = TempRepo::new();
    std::fs::remove_file(repo.path().join("README.md")).unwrap();
    let ws = Workspace::find(repo.path()).unwrap();
    assert!(!ws.files().unwrap().contains(&"README.md".to_string()));
}

#[test]
fn write_is_atomic() {
    let repo = TempRepo::new();
    let ws = Workspace::find(repo.path()).unwrap();
    ws.write("secrets/x.yaml", "one: 1\n").unwrap();
    ws.write("secrets/x.yaml", "two: 2\n").unwrap();
    let dir = ws.config_dir.join("secrets");
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["x.yaml".to_string()]);
    assert_eq!(
        std::fs::read_to_string(dir.join("x.yaml")).unwrap(),
        "two: 2\n"
    );
}

/// Windows's `canonicalize` gives verbatim `\\?\C:\…` paths, which git
/// doesn't take as a working directory and which read badly in messages.
#[cfg(windows)]
#[test]
fn paths_are_not_verbatim_on_windows() {
    let repo = TempRepo::new();
    let ws = Workspace::find(repo.path()).unwrap();
    for path in [&ws.root, &ws.config_dir] {
        assert!(
            !path.to_string_lossy().starts_with(r"\\?\"),
            "{}",
            path.display()
        );
    }
}

#[cfg(unix)]
#[test]
fn reads_and_writes_refuse_links() {
    let repo = TempRepo::new();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("db.yaml");
    std::fs::write(&target, "a: 1\n").unwrap();
    let dir = outside.path().join("dir");
    std::fs::create_dir(&dir).unwrap();
    let staging = repo.path().join("secrets/staging");
    std::fs::create_dir_all(&staging).unwrap();
    std::os::unix::fs::symlink(&target, staging.join("link.yaml")).unwrap();
    std::os::unix::fs::symlink(&dir, staging.join("ext")).unwrap();

    let ws = Workspace::find(repo.path()).unwrap();
    assert!(ws.through_link("secrets/staging/link.yaml").unwrap());
    assert!(ws.through_link("secrets/staging/ext/new.yaml").unwrap());
    assert!(!ws.through_link("secrets/staging/plain.yaml").unwrap());
    let err = ws.read("secrets/staging/link.yaml").unwrap_err();
    assert!(matches!(err, Error::Linked { .. }), "{err}");
    assert!(
        err.to_string().contains("`secrets/staging/link.yaml`"),
        "{err}"
    );
    let err = ws.write("secrets/staging/ext/new.yaml", "x").unwrap_err();
    assert!(matches!(err, Error::Linked { .. }), "{err}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "a: 1\n");
}

#[test]
fn hard_links_share_a_file_id() {
    let repo = TempRepo::new();
    repo.write("secrets/a.yaml", "a: 1\n");
    repo.write("secrets/c.yaml", "a: 1\n");
    let dir = repo.path().join("secrets");
    std::fs::hard_link(dir.join("a.yaml"), dir.join("b.yaml")).unwrap();
    let ws = Workspace::find(repo.path()).unwrap();
    let id = |rel: &str| ws.file_id(rel).unwrap();
    assert!(id("secrets/a.yaml").is_some());
    assert_eq!(id("secrets/a.yaml"), id("secrets/b.yaml"));
    assert_ne!(id("secrets/a.yaml"), id("secrets/c.yaml"));
    assert_eq!(id("secrets/missing.yaml"), None);
}
