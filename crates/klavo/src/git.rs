//! Git, by running the `git` binary.
//!
//! Git's own messages that end up in errors or results are passed through
//! [`term::clean`](crate::term::clean) when they are captured, so everything
//! stored here is safe to print.

use std::path::Path;
use std::process::{Command, Stdio};

use crate::Error;
use crate::config::SopsYaml;
use crate::term;
use crate::workspace::Workspace;

const SOPS_YAML: &str = ".sops.yaml";

#[derive(Debug)]
pub(crate) struct Out {
    pub ok: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    /// Git's message, cleaned for the terminal.
    pub stderr: String,
}

/// Runs git in `dir`. The result doesn't depend on the user's git settings
/// for paths (`core.quotepath`, pathspec magic) or on the language.
pub(crate) fn run_git(dir: &Path, args: &[&str]) -> Result<Out, Error> {
    spawn_git(dir, args).map_err(|e| {
        let reason = if e.kind() == std::io::ErrorKind::NotFound {
            "git isn't installed or isn't on PATH".to_string()
        } else {
            e.to_string()
        };
        Error::Git {
            action: "run git".into(),
            reason,
        }
    })
}

fn spawn_git(dir: &Path, args: &[&str]) -> std::io::Result<Out> {
    let output = Command::new("git")
        .args(["-c", "core.quotepath=off", "--literal-pathspecs"])
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .output()?;
    Ok(Out {
        ok: output.status.success(),
        code: output.status.code(),
        stdout: output.stdout,
        stderr: term::clean(String::from_utf8_lossy(&output.stderr).trim()).into_owned(),
    })
}

/// The top-level directory of the git repository containing `dir`, as git
/// prints it; `None` when `dir` isn't in one or git isn't installed.
pub(crate) fn repo_top(dir: &Path) -> Result<Option<String>, Error> {
    let out = match spawn_git(dir, &["rev-parse", "--show-toplevel"]) {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::Git {
                action: "run git".into(),
                reason: e.to_string(),
            });
        }
    };
    if out.ok {
        let top = String::from_utf8_lossy(&out.stdout);
        return Ok(Some(top.trim_end_matches(['\n', '\r']).to_string()));
    }
    if out.stderr.contains("not a git repository") {
        return Ok(None);
    }
    check("find the repository", out).map(|_| None)
}

/// Turns a failed run into `Error::Git`.
pub(crate) fn check(action: &str, out: Out) -> Result<Out, Error> {
    if out.ok {
        return Ok(out);
    }
    // Some failures (nothing to commit) are explained on stdout.
    let stdout = term::clean(String::from_utf8_lossy(&out.stdout).trim()).into_owned();
    let reason = if out.stderr.is_empty() && !stdout.is_empty() {
        stdout
    } else if out.stderr.is_empty() {
        match out.code {
            Some(code) => format!("git exited with status {code}"),
            None => "git was stopped".to_string(),
        }
    } else {
        out.stderr
    };
    Err(Error::Git {
        action: action.to_string(),
        reason,
    })
}

/// A change to commit.
#[derive(Debug, Clone)]
pub struct Change {
    /// What is being done (`grant`, `onboard`, …); names the branch.
    pub action: String,
    /// What it is done to; names the branch.
    pub name: String,
    pub message: String,
    /// The files to commit, relative to the config dir.
    pub paths: Vec<String>,
    /// Commit on the branch that is checked out instead of a new one.
    pub on_current_branch: bool,
    /// Leave the changes in the working tree.
    pub no_commit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The branch the commit is on; `None` when nothing was committed.
    pub branch: Option<String>,
    /// Nothing was committed because the workspace isn't in a git repository.
    pub no_repo: bool,
    pub pushed: bool,
    /// The page that opens a pull request for the branch, once it is pushed.
    pub link: Option<String>,
    /// Git's message, if the push failed. The commit stays.
    pub push_error: Option<String>,
}

/// A person or machine listed in some committed version of `.sops.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormerMember {
    /// The name they were last listed under.
    pub name: String,
    /// `age1…`
    pub age: String,
    /// A person's SSH key (`ssh-ed25519 AAAA…`); `None` for a machine.
    pub ssh: Option<String>,
}

/// A commit to compare the working tree with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    pub commit: String,
    /// The default branch, when the commit is where this branch left it;
    /// `None` when it is HEAD.
    pub branch: Option<String>,
}

/// A regular file in a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeFile {
    /// `/`-separated, relative to the config dir.
    pub path: String,
    /// The id of its content.
    pub blob: String,
}

/// Git for a workspace. Outside a git repository every method answers as
/// for a repository with nothing to report: no changes, no history, no
/// branch, and [`Git::publish`] commits nothing.
pub struct Git<'a> {
    ws: &'a Workspace,
}

impl<'a> Git<'a> {
    pub fn new(ws: &'a Workspace) -> Git<'a> {
        Git { ws }
    }

    fn repo(&self) -> bool {
        self.ws.in_git
    }

    fn run(&self, args: &[&str]) -> Result<Out, Error> {
        run_git(&self.ws.config_dir, args)
    }

    fn run_ok(&self, action: &str, args: &[&str]) -> Result<Out, Error> {
        check(action, self.run(args)?)
    }

    fn succeeds(&self, args: &[&str]) -> Result<bool, Error> {
        Ok(self.run(args)?.ok)
    }

    /// The files under `paths` with changes: modified, staged, or untracked.
    /// Sorted, relative to the config dir.
    pub fn dirty(&self, paths: &[String]) -> Result<Vec<String>, Error> {
        self.changed(paths, true)
    }

    /// The files under `paths` that git tracks and that have changes,
    /// staged or not. Sorted, relative to the config dir.
    pub fn modified(&self, paths: &[String]) -> Result<Vec<String>, Error> {
        self.changed(paths, false)
    }

    fn changed(&self, paths: &[String], untracked: bool) -> Result<Vec<String>, Error> {
        if paths.is_empty() || !self.repo() {
            return Ok(Vec::new());
        }
        let untracked = if untracked {
            "--untracked-files=all"
        } else {
            "--untracked-files=no"
        };
        let mut args = vec!["status", "--porcelain=v1", "-z", untracked, "--"];
        args.extend(paths.iter().map(String::as_str));
        let out = self.run_ok("check for changes", &args)?;
        let text = String::from_utf8_lossy(&out.stdout);
        // Porcelain paths are relative to the repository root.
        let prefix = match self.ws.config_prefix() {
            p if p.is_empty() => p,
            p => format!("{p}/"),
        };
        let mut dirty = Vec::new();
        let mut entries = text.split('\0').filter(|e| !e.is_empty());
        while let Some(entry) = entries.next() {
            let (Some(status), Some(path)) = (entry.get(..2), entry.get(3..)) else {
                continue;
            };
            // A rename or copy is followed by the path it came from.
            if status.contains(['R', 'C']) {
                entries.next();
            }
            if let Some(rel) = path.strip_prefix(&prefix) {
                dirty.push(rel.to_string());
            }
        }
        dirty.sort();
        dirty.dedup();
        Ok(dirty)
    }

    /// The text of a file (relative to the config dir) as HEAD has it;
    /// `None` before the first commit, when HEAD has no such file, or when
    /// it isn't text.
    pub fn at_head(&self, path: &str) -> Result<Option<String>, Error> {
        if !self.repo() {
            return Ok(None);
        }
        let out = self.run(&["cat-file", "blob", &format!("HEAD:{}", self.in_repo(path))])?;
        if !out.ok {
            return Ok(None);
        }
        Ok(String::from_utf8(out.stdout).ok())
    }

    /// What to compare the working tree with: the commit where this
    /// branch left the default branch (the local one, else `origin`'s).
    /// On the default branch itself, on a branch without commits of its
    /// own, or without a default branch: HEAD. `None` before the first
    /// commit and without a repository.
    pub fn base(&self) -> Result<Option<Base>, Error> {
        if !self.repo() {
            return Ok(None);
        }
        let Some(head) = self.commit_of("HEAD")? else {
            return Ok(None);
        };
        let branch = self.default_branch()?;
        for prefix in ["refs/heads", "refs/remotes/origin"] {
            let reference = format!("{prefix}/{branch}");
            if self.commit_of(&reference)?.is_none() {
                continue;
            }
            let out = self.run(&["merge-base", "HEAD", &reference])?;
            if out.ok {
                let fork = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !fork.is_empty() && fork != head {
                    return Ok(Some(Base {
                        commit: fork,
                        branch: Some(branch),
                    }));
                }
            }
            break;
        }
        Ok(Some(Base {
            commit: head,
            branch: None,
        }))
    }

    /// The commit `rev` names, or `None` when there is none.
    fn commit_of(&self, rev: &str) -> Result<Option<String>, Error> {
        let out = self.run(&[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])?;
        let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((out.ok && !id.is_empty()).then_some(id))
    }

    /// The regular files of `commit` under the config dir, sorted. Links
    /// and submodules are left out, so nothing is read through a link.
    pub fn files_at(&self, commit: &str) -> Result<Vec<TreeFile>, Error> {
        let out = self.run_ok(
            "list the files of a commit",
            &["ls-tree", "-r", "-z", "--full-tree", commit],
        )?;
        let prefix = match self.ws.config_prefix() {
            p if p.is_empty() => p,
            p => format!("{p}/"),
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut files = Vec::new();
        // `<mode> <type> <id>\t<path>`
        for entry in text.split('\0').filter(|e| !e.is_empty()) {
            let Some((info, path)) = entry.split_once('\t') else {
                continue;
            };
            let mut info = info.split(' ');
            let (Some(mode), Some("blob"), Some(blob)) = (info.next(), info.next(), info.next())
            else {
                continue;
            };
            if !matches!(mode, "100644" | "100755") {
                continue;
            }
            if let Some(rel) = path.strip_prefix(&prefix) {
                files.push(TreeFile {
                    path: rel.to_string(),
                    blob: blob.to_string(),
                });
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(files)
    }

    /// The content of a blob, or `None` when it isn't text.
    pub fn blob_text(&self, blob: &str) -> Result<Option<String>, Error> {
        let out = self.run_ok("read a file of a commit", &["cat-file", "blob", blob])?;
        Ok(String::from_utf8(out.stdout).ok())
    }

    /// A path relative to the config dir, relative to the repository root.
    fn in_repo(&self, path: &str) -> String {
        match self.ws.config_prefix() {
            p if p.is_empty() => path.to_string(),
            p => format!("{p}/{path}"),
        }
    }

    /// Every age key listed for a person or machine in any committed
    /// version of `.sops.yaml` reachable from HEAD, newest version first,
    /// once per key. Versions that don't parse or have no `klavo:` section
    /// are skipped. Empty before the first commit and without a repository.
    pub fn former_members(&self) -> Result<Vec<FormerMember>, Error> {
        let mut former: Vec<FormerMember> = Vec::new();
        if !self.repo() || !self.succeeds(&["rev-parse", "--verify", "--quiet", "HEAD"])? {
            return Ok(former);
        }
        let log = self.run_ok(
            "read the history of .sops.yaml",
            &["log", "--format=%H", "HEAD", "--", SOPS_YAML],
        )?;
        let in_repo = self.in_repo(SOPS_YAML);
        for sha in String::from_utf8_lossy(&log.stdout).split_whitespace() {
            let show = self.run(&["show", &format!("{sha}:{in_repo}")])?;
            if !show.ok {
                continue;
            }
            let Ok(cfg) = SopsYaml::parse_history(&String::from_utf8_lossy(&show.stdout)) else {
                continue;
            };
            let Some(klavo) = cfg.klavo() else {
                continue;
            };
            let listed = klavo
                .people
                .iter()
                .map(|p| (&p.name, &p.age, Some(&p.ssh)))
                .chain(klavo.machines.iter().map(|m| (&m.name, &m.age, None)));
            for (name, age, ssh) in listed {
                if !former.iter().any(|f| &f.age == age) {
                    former.push(FormerMember {
                        name: name.clone(),
                        age: age.clone(),
                        ssh: ssh.cloned(),
                    });
                }
            }
        }
        Ok(former)
    }

    /// The checked-out branch, or `None` when HEAD is detached or there is
    /// no repository.
    pub fn current_branch(&self) -> Result<Option<String>, Error> {
        if !self.repo() {
            return Ok(None);
        }
        let out = self.run(&["symbolic-ref", "--short", "-q", "HEAD"])?;
        if out.ok {
            return Ok(Some(
                String::from_utf8_lossy(&out.stdout).trim().to_string(),
            ));
        }
        if out.code == Some(1) && out.stderr.is_empty() {
            return Ok(None);
        }
        check("read the current branch", out).map(|_| None)
    }

    /// `origin`'s default branch; else `main` if it exists, else `master`.
    pub fn default_branch(&self) -> Result<String, Error> {
        let out = self.run(&["symbolic-ref", "--short", "-q", "refs/remotes/origin/HEAD"])?;
        if out.ok {
            let name = String::from_utf8_lossy(&out.stdout);
            if let Some(branch) = name.trim().strip_prefix("origin/") {
                return Ok(branch.to_string());
            }
        }
        for candidate in ["main", "master"] {
            if self.branch_exists(candidate)? {
                return Ok(candidate.to_string());
            }
        }
        Ok(self.current_branch()?.unwrap_or_else(|| "main".to_string()))
    }

    /// Whether a branch of that name exists here or was already pushed to
    /// `origin` (as far as the last fetch knows).
    fn branch_exists(&self, name: &str) -> Result<bool, Error> {
        for prefix in ["refs/heads", "refs/remotes/origin"] {
            let reference = format!("{prefix}/{name}");
            if self.succeeds(&["rev-parse", "--verify", "--quiet", &reference])? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Commits `change.paths` (and nothing else that is staged) on a new
    /// branch, or on the current one, then pushes it to `origin`.
    pub fn publish(&self, change: &Change) -> Result<Published, Error> {
        let none = Published {
            branch: None,
            no_repo: false,
            pushed: false,
            link: None,
            push_error: None,
        };
        if change.no_commit {
            return Ok(none);
        }
        if !self.repo() {
            return Ok(Published {
                no_repo: true,
                ..none
            });
        }
        // Check before creating a branch, so a no-op leaves nothing behind.
        if self.dirty(&change.paths)?.is_empty() {
            return Err(Error::Git {
                action: "commit".into(),
                reason: format!(
                    "there are no changes to {}; make the change first",
                    change.paths.join(", ")
                ),
            });
        }
        let branch = if change.on_current_branch {
            self.current_branch()?.ok_or_else(|| Error::Git {
                action: "commit".into(),
                reason: "HEAD isn't on a branch; check out a branch first".into(),
            })?
        } else {
            let branch = self.free_branch_name(change)?;
            self.run_ok("create the branch", &["checkout", "-b", &branch])?;
            branch
        };

        let paths: Vec<&str> = change.paths.iter().map(String::as_str).collect();
        // `commit --only` needs files git already knows about.
        let mut add = vec!["add", "-A", "--"];
        add.extend(&paths);
        self.run_ok("stage the changed files", &add)?;
        let mut commit = vec!["commit", "--only", "-m", change.message.as_str(), "--"];
        commit.extend(&paths);
        self.run_ok("commit", &commit)?;

        let remote = self.run(&["remote", "get-url", "origin"])?;
        if !remote.ok {
            return Ok(Published {
                branch: Some(branch),
                ..none
            });
        }
        let remote_url = String::from_utf8_lossy(&remote.stdout).trim().to_string();
        let has_upstream = change.on_current_branch
            && self.succeeds(&["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"])?;
        let push = if has_upstream {
            self.run(&["push"])?
        } else {
            self.run(&["push", "-u", "origin", &branch])?
        };
        if push.ok {
            let link = pr_link(&remote_url, &branch);
            Ok(Published {
                branch: Some(branch),
                pushed: true,
                link,
                push_error: None,
                ..none
            })
        } else {
            let reason = match push.stderr {
                m if m.is_empty() => "git push failed".to_string(),
                m => m,
            };
            Ok(Published {
                branch: Some(branch),
                push_error: Some(reason),
                ..none
            })
        }
    }

    /// `klavo/<action>-<name>`, with `-2`, `-3`, … if that branch exists.
    fn free_branch_name(&self, change: &Change) -> Result<String, Error> {
        let base = if change.name.is_empty() {
            format!("klavo/{}", change.action)
        } else {
            format!("klavo/{}-{}", change.action, change.name)
        };
        let mut candidate = base.clone();
        let mut n = 2;
        while self.branch_exists(&candidate)? {
            candidate = format!("{base}-{n}");
            n += 1;
        }
        Ok(candidate)
    }
}

/// The page that opens a pull request for `branch`, for the hosts Klavo
/// knows: github.com, gitlab.com and bitbucket.org.
pub fn pr_link(remote_url: &str, branch: &str) -> Option<String> {
    let (host, path) = split_remote(remote_url.trim())?;
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let segments = path.split('/').count();
    if path.split('/').any(str::is_empty) {
        return None;
    }
    match host.to_ascii_lowercase().as_str() {
        "github.com" if segments == 2 => Some(format!(
            "https://github.com/{path}/pull/new/{}",
            percent_encode(branch, true)
        )),
        "gitlab.com" if segments >= 2 => Some(format!(
            "https://gitlab.com/{path}/-/merge_requests/new?merge_request%5Bsource_branch%5D={}",
            percent_encode(branch, false)
        )),
        "bitbucket.org" if segments == 2 => Some(format!(
            "https://bitbucket.org/{path}/pull-requests/new?source={}",
            percent_encode(branch, false)
        )),
        _ => None,
    }
}

/// Splits `https://`, `ssh://` and scp-style remotes into host and path.
fn split_remote(url: &str) -> Option<(&str, &str)> {
    let (authority_and_path, scp) = if let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("ssh://"))
    {
        (rest, false)
    } else if url.contains("://") {
        return None;
    } else {
        (url, true)
    };
    let (authority, path) = if scp {
        authority_and_path.split_once(':')?
    } else {
        authority_and_path.split_once('/')?
    };
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    // A port is only possible in the URL forms.
    let host = if scp { host } else { host.split(':').next()? };
    (!host.is_empty()).then_some((host, path))
}

fn percent_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
