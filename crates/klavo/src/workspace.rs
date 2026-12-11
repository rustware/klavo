//! Where Klavo works: the git repository, the nearest `.sops.yaml`, and the
//! files around it. Without git (none installed, or no repository), the
//! nearest `.sops.yaml` alone says where.
//!
//! Every Klavo path is `/`-separated and relative to the directory holding
//! `.sops.yaml` (the config dir), which is what generated rules match.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::Error;
use crate::config::SopsYaml;
use crate::git::{check, repo_top, run_git};

const SOPS_YAML: &str = ".sops.yaml";

#[derive(Debug, Clone)]
pub struct Workspace {
    /// The repository's top-level directory; outside a repository, the
    /// config dir.
    pub root: PathBuf,
    /// The directory holding the nearest `.sops.yaml` (or `root` if there is none).
    pub config_dir: PathBuf,
    /// Whether `root` is a git repository Klavo can use. When it isn't,
    /// Klavo lists files by walking the folder and commits nothing.
    pub in_git: bool,
}

/// Which file a path leads to on disk: two paths with the same id are the
/// same file (a hard link, or another spelling on a file system that
/// ignores case).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileId {
    volume: u64,
    index: u128,
}

/// The largest file that is read as a possible sops file stored as INI or whole.
pub(crate) const CANDIDATE_LIMIT: u64 = 16 * 1024 * 1024;

pub(crate) fn io_error(path: &Path, source: std::io::Error) -> Error {
    Error::Io {
        path: crate::term::clean_line(&path.display().to_string()).into_owned(),
        source,
    }
}

impl Workspace {
    /// Finds the repository containing `cwd`, and the nearest `.sops.yaml`
    /// between `cwd` and the repository root. Outside a repository, or
    /// when git isn't installed, the nearest `.sops.yaml` from `cwd` up is
    /// both root and config dir; with none, `cwd` is.
    pub fn find(cwd: &Path) -> Result<Workspace, Error> {
        let start = dunce::canonicalize(cwd).map_err(|e| io_error(cwd, e))?;
        let Some(top) = repo_top(cwd)? else {
            let config_dir = start
                .ancestors()
                .find(|dir| dir.join(SOPS_YAML).is_file())
                .unwrap_or(&start)
                .to_path_buf();
            return Ok(Workspace {
                root: config_dir.clone(),
                config_dir,
                in_git: false,
            });
        };
        // `dunce`: on Windows, `canonicalize` gives `\\?\C:\…` paths that
        // git refuses as a working directory and that read badly.
        let root =
            dunce::canonicalize(Path::new(&top)).map_err(|e| io_error(Path::new(&top), e))?;
        let config_dir = start
            .ancestors()
            .take_while(|dir| dir.starts_with(&root))
            .find(|dir| dir.join(SOPS_YAML).is_file())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| root.clone());
        Ok(Workspace {
            root,
            config_dir,
            in_git: true,
        })
    }

    /// The parsed `.sops.yaml`, or `None` if the file doesn't exist.
    pub fn load(&self) -> Result<Option<SopsYaml>, Error> {
        match self.read(SOPS_YAML)? {
            Some(text) => SopsYaml::parse(&text).map(Some),
            None => Ok(None),
        }
    }

    /// The files git knows or would add (ignored files excluded), sorted,
    /// relative to the config dir. Outside a repository, every file under
    /// the config dir but those in hidden folders (`.git`, `.venv`, …);
    /// links to files are listed, links to folders aren't followed.
    pub fn files(&self) -> Result<Vec<String>, Error> {
        if !self.in_git {
            return self.walk();
        }
        let out = run_git(
            &self.config_dir,
            &[
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
        )?;
        let out = check("list the files", out)?;
        let mut files: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .split('\0')
            .filter(|p| !p.is_empty())
            // Tracked files deleted from disk, and submodules, aren't files.
            .filter(|p| self.path_of(p).is_file())
            .map(str::to_string)
            .collect();
        files.sort();
        files.dedup();
        Ok(files)
    }

    /// Whether `rel`, or a directory on the way to it below the config dir,
    /// is a symbolic link. Looks at each part in turn and stops at the
    /// first that doesn't exist. Links at or above the config dir don't
    /// count: [`Workspace::find`] resolves them.
    pub fn through_link(&self, rel: &str) -> Result<bool, Error> {
        let mut path = self.config_dir.clone();
        for part in rel.split('/') {
            path.push(part);
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_symlink() => return Ok(true),
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(false);
                }
                Err(e) => return Err(io_error(&path, e)),
            }
        }
        Ok(false)
    }

    /// [`Error::Linked`] if `rel` is or goes through a symbolic link.
    fn refuse_links(&self, rel: &str) -> Result<(), Error> {
        if self.through_link(rel)? {
            return Err(Error::Linked {
                path: crate::term::clean_line(rel).into_owned(),
            });
        }
        Ok(())
    }

    /// Which file on disk `rel` is, or `None` if it doesn't exist.
    pub fn file_id(&self, rel: &str) -> Result<Option<FileId>, Error> {
        let path = self.path_of(rel);
        match file_id_of(&path) {
            Ok(id) => Ok(Some(id)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&path, e)),
        }
    }

    /// [`Workspace::files`] without git.
    fn walk(&self) -> Result<Vec<String>, Error> {
        let mut files = Vec::new();
        let mut dirs = vec![(self.config_dir.clone(), String::new())];
        while let Some((dir, prefix)) = dirs.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                // As git does, a folder below the config dir that can't be
                // read is passed over.
                Err(e)
                    if !prefix.is_empty() && e.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    continue;
                }
                Err(e) => return Err(io_error(&dir, e)),
            };
            for entry in entries {
                let entry = entry.map_err(|e| io_error(&dir, e))?;
                // A name that isn't UTF-8 can't be matched by a rule.
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let rel = format!("{prefix}{name}");
                let path = entry.path();
                // Doesn't follow a link.
                let kind = entry.file_type().map_err(|e| io_error(&path, e))?;
                if kind.is_dir() {
                    if !name.starts_with('.') {
                        dirs.push((path, format!("{rel}/")));
                    }
                } else if kind.is_file() || (kind.is_symlink() && path.is_file()) {
                    files.push(rel);
                }
            }
        }
        files.sort();
        Ok(files)
    }

    /// A file's text, or `None` if it doesn't exist. Refuses a path that
    /// is or goes through a symbolic link.
    pub fn read(&self, rel: &str) -> Result<Option<String>, Error> {
        self.refuse_links(rel)?;
        let path = self.path_of(rel);
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&path, e)),
        }
    }

    /// The text of a file that may be a sops file stored as INI or whole (any
    /// file can be one), or `None` if it can't be: it is gone, larger than
    /// [`CANDIDATE_LIMIT`], not UTF-8 or, with `json_only`, doesn't start
    /// with `{`. Reads the size and the first bytes before anything else.
    /// Refuses a path that is or goes through a symbolic link.
    pub(crate) fn read_candidate(
        &self,
        rel: &str,
        json_only: bool,
    ) -> Result<Option<String>, Error> {
        self.refuse_links(rel)?;
        let path = self.path_of(rel);
        let skip = |e: std::io::Error| match e.kind() {
            std::io::ErrorKind::NotFound => Ok(None),
            _ => Err(io_error(&path, e)),
        };
        let mut file = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) => return skip(e),
        };
        match file.metadata() {
            Ok(m) if m.len() > CANDIDATE_LIMIT => return Ok(None),
            Ok(_) => {}
            Err(e) => return skip(e),
        }
        let mut bytes = Vec::new();
        if json_only {
            let mut head = [0u8; 512];
            let n = match file.read(&mut head) {
                Ok(n) => n,
                Err(e) => return skip(e),
            };
            let first = head[..n].iter().find(|b| !b.is_ascii_whitespace());
            if first != Some(&b'{') {
                return Ok(None);
            }
            bytes.extend_from_slice(&head[..n]);
        }
        if let Err(e) = file.take(CANDIDATE_LIMIT + 1).read_to_end(&mut bytes) {
            return skip(e);
        }
        if bytes.len() as u64 > CANDIDATE_LIMIT {
            return Ok(None);
        }
        Ok(String::from_utf8(bytes).ok())
    }

    /// Replaces a file's content in one step: the text goes to a temporary
    /// file in the same directory, which is then renamed over the target.
    /// Refuses a path that is or goes through a symbolic link.
    pub fn write(&self, rel: &str, text: &str) -> Result<(), Error> {
        self.refuse_links(rel)?;
        let path = self.path_of(rel);
        let dir = path.parent().unwrap_or(&self.config_dir);
        std::fs::create_dir_all(dir).map_err(|e| io_error(dir, e))?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".klavo-")
            .suffix(".tmp")
            .tempfile_in(dir)
            .map_err(|e| io_error(dir, e))?;
        tmp.write_all(text.as_bytes())
            .and_then(|()| tmp.as_file().sync_all())
            .map_err(|e| io_error(&path, e))?;
        // A rewritten file keeps the permissions it had.
        if let Ok(meta) = std::fs::metadata(&path) {
            let _ = tmp.as_file().set_permissions(meta.permissions());
        }
        tmp.persist(&path).map_err(|e| io_error(&path, e.error))?;
        Ok(())
    }

    fn path_of(&self, rel: &str) -> PathBuf {
        let mut path = self.config_dir.clone();
        path.extend(rel.split('/'));
        path
    }

    /// The path of `config_dir` inside the repository, `/`-separated, empty at the root.
    pub(crate) fn config_prefix(&self) -> String {
        let rel = self
            .config_dir
            .strip_prefix(&self.root)
            .unwrap_or(Path::new(""));
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/")
    }
}

#[cfg(unix)]
fn file_id_of(path: &Path) -> std::io::Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)?;
    Ok(FileId {
        volume: meta.dev(),
        index: u128::from(meta.ino()),
    })
}

#[cfg(windows)]
fn file_id_of(path: &Path) -> std::io::Result<FileId> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let file = std::fs::File::open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open for the whole call, and `info` is a
    // writable structure of the type the function fills.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(FileId {
        volume: u64::from(info.dwVolumeSerialNumber),
        index: (u128::from(info.nFileIndexHigh) << 32) | u128::from(info.nFileIndexLow),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace(files: &[(&str, &[u8])]) -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().unwrap();
        for (name, bytes) in files {
            std::fs::write(dir.path().join(name), bytes).unwrap();
        }
        let ws = Workspace {
            root: dir.path().to_path_buf(),
            config_dir: dir.path().to_path_buf(),
            in_git: false,
        };
        (dir, ws)
    }

    #[test]
    fn candidates_are_small_utf8_and_json_when_asked() {
        let big = vec![b'{'; CANDIDATE_LIMIT as usize + 1];
        let (_dir, ws) = workspace(&[
            ("json", b"  \n{\"a\": 1}\n"),
            ("ini", b"[a]\nb = c\n"),
            ("png", b"\x89PNG\r\n\x1a\n\0\0"),
            ("text", b"hello\n"),
            ("blank", b" \n \n"),
            ("latin1", b"{\xff}"),
            ("big", &big),
        ]);
        let read = |name: &str, json_only| ws.read_candidate(name, json_only).unwrap();
        assert_eq!(read("json", true).as_deref(), Some("  \n{\"a\": 1}\n"));
        assert_eq!(read("ini", false).as_deref(), Some("[a]\nb = c\n"));
        assert_eq!(read("ini", true), None);
        for name in ["png", "text", "blank", "latin1", "big", "missing"] {
            assert_eq!(read(name, true), None, "{name}");
        }
        assert_eq!(read("png", false), None);
        assert_eq!(read("big", false), None);
    }
}
