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

#[test]
fn not_a_repo_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let err = Workspace::find(dir.path()).unwrap_err();
    assert!(matches!(err, Error::NotARepo), "{err}");
    assert!(err.to_string().contains("git init"));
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
