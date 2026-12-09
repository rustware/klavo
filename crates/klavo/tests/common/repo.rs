//! A throwaway git repository with a bare `origin`, isolated from the
//! machine's git configuration.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Once, OnceLock};

static ISOLATE: Once = Once::new();
static EMPTY_CONFIG: OnceLock<PathBuf> = OnceLock::new();

/// Points git at an empty global configuration and a fixed identity, for the
/// test process and everything it starts (including the code under test).
fn isolate() {
    ISOLATE.call_once(|| {
        let dir = tempfile::tempdir().unwrap().keep();
        let config = dir.join("gitconfig");
        std::fs::write(&config, "").unwrap();
        let _ = EMPTY_CONFIG.set(config.clone());
        // SAFETY: runs once, before any test starts git; nothing else in the
        // test process reads or writes these variables concurrently.
        unsafe {
            std::env::set_var("GIT_CONFIG_GLOBAL", &config);
            std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
            std::env::set_var("GIT_AUTHOR_NAME", "Test Author");
            std::env::set_var("GIT_AUTHOR_EMAIL", "author@example.com");
            std::env::set_var("GIT_COMMITTER_NAME", "Test Committer");
            std::env::set_var("GIT_COMMITTER_EMAIL", "committer@example.com");
            // A test run from inside a git hook must not touch that repository.
            for var in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"] {
                std::env::remove_var(var);
            }
        }
    });
}

fn git_in(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub struct TempRepo {
    _dir: tempfile::TempDir,
    work: PathBuf,
    origin: PathBuf,
}

impl TempRepo {
    /// A repository with one commit on `main`, pushed to a bare `origin`.
    pub fn new() -> TempRepo {
        isolate();
        let dir = tempfile::tempdir().unwrap();
        let base = dunce::canonicalize(dir.path()).unwrap();
        let work = base.join("work");
        let origin = base.join("origin.git");
        std::fs::create_dir(&work).unwrap();
        std::fs::create_dir(&origin).unwrap();
        git_in(&origin, &["init", "--bare", "-b", "main"]);
        git_in(&work, &["init", "-b", "main"]);
        let repo = TempRepo {
            _dir: dir,
            work,
            origin,
        };
        repo.write("README.md", "hello\n");
        repo.git(&["add", "README.md"]);
        repo.git(&["commit", "-m", "initial"]);
        repo.git(&["remote", "add", "origin", repo.origin.to_str().unwrap()]);
        repo.git(&["push", "-u", "origin", "main"]);
        repo.git(&["remote", "set-head", "origin", "main"]);
        repo
    }

    pub fn path(&self) -> &Path {
        &self.work
    }

    /// Writes a file (creating directories) relative to the repository root.
    pub fn write(&self, rel: &str, text: &str) {
        let path = self.work.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// Runs git in the repository and returns its output; fails the test on error.
    pub fn git(&self, args: &[&str]) -> String {
        git_in(&self.work, args)
    }

    /// Runs git in the bare `origin`.
    pub fn origin_git(&self, args: &[&str]) -> String {
        git_in(&self.origin, args)
    }
}
