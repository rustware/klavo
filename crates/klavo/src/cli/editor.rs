//! `klavo edit`: the decrypted text in a private temp file, the person's
//! editor, and the temp file wiped on every way out.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use zeroize::{Zeroize, Zeroizing};

use super::prompt::ask_edit_again;
use super::signals::{self, Hold};
use crate::Error;
use crate::ops::{self, Ctx, Editing, SaveOutcome};
use crate::term::clean_line;
use crate::workspace::io_error;

/// The editor to run, split into words: `VISUAL`, else `EDITOR`, else `vi`
/// (`notepad` on Windows).
pub fn editor_words(var: &dyn Fn(&str) -> Option<String>) -> Result<Vec<String>, Error> {
    let raw = ["VISUAL", "EDITOR"]
        .iter()
        .find_map(|name| var(name).filter(|v| !v.trim().is_empty()))
        .unwrap_or_else(|| if cfg!(windows) { "notepad" } else { "vi" }.to_string());
    editor_words_for(&raw, cfg!(windows), &|p| p.is_file())
}

/// Splits an editor setting into the program and its arguments. On Windows
/// a value that names an existing file is that program, whole: shell-style
/// splitting would eat the backslashes of `C:\Program Files\…`.
pub fn editor_words_for(
    raw: &str,
    windows: bool,
    exists: &dyn Fn(&Path) -> bool,
) -> Result<Vec<String>, Error> {
    let bad = |reason: &str| Error::Editor {
        cmd: clean_line(raw).into_owned(),
        reason: reason.into(),
    };
    let whole = raw.trim();
    if windows && exists(Path::new(whole)) {
        return Ok(vec![whole.to_string()]);
    }
    let words = shell_words::split(raw).map_err(|_| bad("can't be split into words"))?;
    if words.is_empty() {
        return Err(bad("is empty"));
    }
    Ok(words)
}

/// The temp directory, until it is wiped. Whoever takes it out wipes it,
/// holding the lock until done, so it is wiped exactly once and a watcher
/// that exits the process can't cut a wipe short.
type Slot = std::sync::Arc<std::sync::Mutex<Option<tempfile::TempDir>>>;

fn lock(slot: &Slot) -> std::sync::MutexGuard<'_, Option<tempfile::TempDir>> {
    slot.lock().unwrap_or_else(|e| e.into_inner())
}

/// A private temp directory holding one file. Dropping it overwrites every
/// file in the directory with zeros (editors leave swap and backup files
/// there too) and deletes the directory.
pub struct TempCopy {
    dir: Slot,
    file: PathBuf,
}

impl TempCopy {
    /// Writes `text` to `<new private dir>/<name>`: the directory is mode
    /// 0700 and the file 0600 on Unix.
    pub fn create(name: &str, text: &str) -> Result<TempCopy, Error> {
        let dir = tempfile::Builder::new()
            .prefix("klavo-")
            .tempdir()
            .map_err(|e| io_error(&std::env::temp_dir(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
                .map_err(|e| io_error(dir.path(), e))?;
        }
        let file = dir.path().join(name);
        let copy = TempCopy {
            dir: std::sync::Arc::new(std::sync::Mutex::new(Some(dir))),
            file,
        };
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options
            .open(&copy.file)
            .map_err(|e| io_error(&copy.file, e))?;
        f.write_all(text.as_bytes())
            .and_then(|_| f.flush())
            .map_err(|e| io_error(&copy.file, e))?;
        Ok(copy)
    }

    pub fn path(&self) -> &Path {
        &self.file
    }

    /// The file's text now, in a buffer that is wiped when dropped.
    pub fn read(&self) -> Result<Zeroizing<String>, Error> {
        let mut f = File::open(&self.file).map_err(|e| io_error(&self.file, e))?;
        let len = f.metadata().map_err(|e| io_error(&self.file, e))?.len() as usize;
        // Sized once, so reading never leaves a copy behind in a freed buffer.
        let mut buf = Zeroizing::new(vec![0u8; len]);
        f.read_exact(&mut buf)
            .map_err(|e| io_error(&self.file, e))?;
        match String::from_utf8(std::mem::take(&mut *buf)) {
            Ok(text) => Ok(Zeroizing::new(text)),
            Err(e) => {
                e.into_bytes().zeroize();
                Err(Error::EditedFileInvalid {
                    reason: "it isn't UTF-8 text".into(),
                })
            }
        }
    }
}

/// Overwrites a file with zeros, then deletes it. Best effort. On Unix the
/// zeros go only to a file that has no other name and is opened without
/// following a link, and is the very file that was looked at first: a link
/// to someone's real file is removed, never written through.
fn wipe(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_file()
        && let Some(mut f) = open_for_wipe(path, &meta)
    {
        let zeros = [0u8; 4096];
        let mut left = meta.len();
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            if f.write_all(&zeros[..n]).is_err() {
                break;
            }
            left -= n as u64;
        }
        let _ = f.sync_all();
    }
    let _ = fs::remove_file(path);
}

#[cfg(unix)]
fn open_for_wipe(path: &Path, seen: &fs::Metadata) -> Option<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if seen.nlink() != 1 {
        return None;
    }
    let f = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let opened = f.metadata().ok()?;
    (opened.dev() == seen.dev() && opened.ino() == seen.ino() && opened.nlink() == 1).then_some(f)
}

#[cfg(not(unix))]
fn open_for_wipe(path: &Path, _seen: &fs::Metadata) -> Option<File> {
    OpenOptions::new().write(true).open(path).ok()
}

/// Wipes every file in the directory, then removes it.
fn wipe_dir(dir: tempfile::TempDir) {
    if let Ok(entries) = fs::read_dir(dir.path()) {
        for entry in entries.flatten() {
            wipe(&entry.path());
        }
    }
    let _ = dir.close();
}

impl Drop for TempCopy {
    fn drop(&mut self) {
        let mut slot = lock(&self.dir);
        if let Some(dir) = slot.take() {
            wipe(&self.file);
            wipe_dir(dir);
        }
    }
}

/// While alive, a hang-up or terminate wipes the temp copy and ends Klavo
/// (128 + the signal) from a thread of its own, however stuck the rest of
/// Klavo is (a question on a terminal that went away).
#[cfg(unix)]
pub struct Watcher {
    handle: signal_hook::iterator::Handle,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl TempCopy {
    pub fn watch(&self) -> Result<Watcher, Error> {
        use signal_hook::consts::{SIGHUP, SIGTERM};
        let mut signals =
            signal_hook::iterator::Signals::new([SIGHUP, SIGTERM]).map_err(|e| Error::Io {
                path: "the signal handler".into(),
                source: e,
            })?;
        let handle = signals.handle();
        let slot = self.dir.clone();
        let file = self.file.clone();
        let thread = std::thread::spawn(move || {
            if let Some(sig) = signals.forever().next() {
                let mut held = lock(&slot);
                if let Some(dir) = held.take() {
                    wipe(&file);
                    wipe_dir(dir);
                }
                let _ = crossterm::terminal::disable_raw_mode();
                std::process::exit(128 + sig);
            }
        });
        Ok(Watcher {
            handle,
            thread: Some(thread),
        })
    }
}

#[cfg(unix)]
impl Drop for Watcher {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// While alive, closing the console, logging off or shutting down wipes the
/// temp copy before Windows ends Klavo.
#[cfg(windows)]
pub struct Watcher;

#[cfg(windows)]
impl TempCopy {
    pub fn watch(&self) -> Result<Watcher, Error> {
        let slot = self.dir.clone();
        let file = self.file.clone();
        signals::on_close(Box::new(move || {
            let mut held = lock(&slot);
            if let Some(dir) = held.take() {
                wipe(&file);
                wipe_dir(dir);
            }
        }));
        Ok(Watcher)
    }
}

#[cfg(windows)]
impl Drop for Watcher {
    fn drop(&mut self) {
        signals::clear_on_close();
    }
}

/// Flags that keep vim and neovim from writing copies of the text: no swap
/// file, no viminfo, no undo file, no backup.
pub const VIM_FLAGS: [&str; 7] = [
    "-n",
    "-i",
    "NONE",
    "-c",
    "silent! set noundofile",
    "-c",
    "set nobackup nowritebackup",
];

/// The flags to add for the editor program at `resolved`: vim's for `vim`,
/// `vim.basic`, `vim.tiny` and `nvim`, none for anything else (a `vi` that
/// is busybox or nvi doesn't understand them).
pub fn hardening_args(resolved: &Path) -> &'static [&'static str] {
    let stem = resolved
        .file_stem()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if stem == "vim" || stem.starts_with("vim.") || stem == "nvim" {
        &VIM_FLAGS
    } else {
        &[]
    }
}

/// The program `program` runs, with links followed, so `vi` that is a link
/// to `vim` is known as `vim`. A name with a separator is taken as it is; a
/// bare name is looked up in `path`.
pub fn resolve_program(program: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    let program = crate::ops::run::program_for(program.as_ref());
    let program = Path::new(&program);
    let has_separator = program.components().count() > 1 || program.has_root();
    if has_separator {
        return fs::canonicalize(program).ok();
    }
    std::env::split_paths(path?)
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
        .and_then(|found| fs::canonicalize(found).ok())
}

/// The arguments before the file: the hardening flags for the resolved
/// editor, then the person's own words after the program.
pub fn editor_args(words: &[String], resolved: Option<&Path>) -> Vec<String> {
    let mut args: Vec<String> = resolved
        .map(hardening_args)
        .unwrap_or(&[])
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.extend(words.iter().skip(1).cloned());
    args
}

/// How long a temp copy of Klavo's must sit untouched before a later run
/// removes it as left behind by a crash.
pub const STALE_TEMP: Duration = Duration::from_secs(24 * 60 * 60);

/// Wipes and removes temp copies in `dir` that an earlier run left behind:
/// only `klavo-*` entries of the current user, never links, and only when
/// nothing in them changed for `STALE_TEMP`. Errors are ignored.
pub fn sweep_stale(dir: &Path, now: SystemTime) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !is_klavo_temp_name(&entry.file_name().to_string_lossy()) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !(meta.is_file() || meta.is_dir())
            || !ours(&meta)
            || linked(&meta)
        {
            continue;
        }
        let mut newest = meta.modified().ok();
        if meta.is_dir()
            && let Ok(inside) = fs::read_dir(&path)
        {
            for item in inside.flatten() {
                let modified = fs::symlink_metadata(item.path())
                    .ok()
                    .and_then(|m| m.modified().ok());
                newest = newest.max(modified);
            }
        }
        let stale = newest
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age > STALE_TEMP);
        if !stale {
            continue;
        }
        if meta.is_file() {
            wipe(&path);
        } else {
            wipe_tree(&path);
            let _ = fs::remove_dir_all(&path);
        }
    }
}

/// Whether `name` is one Klavo's own temp files and folders get: `klavo-`
/// or `klavo-sops-` and six letters or digits.
pub fn is_klavo_temp_name(name: &str) -> bool {
    let random = name
        .strip_prefix("klavo-sops-")
        .or_else(|| name.strip_prefix("klavo-"));
    random.is_some_and(|r| r.len() == 6 && r.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// A regular file with another name too (a hard link) may be someone
/// else's file: it is left alone.
#[cfg(unix)]
fn linked(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.is_file() && meta.nlink() != 1
}

#[cfg(not(unix))]
fn linked(_: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn ours(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    meta.uid() == unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn ours(_: &fs::Metadata) -> bool {
    true
}

/// Wipes every regular file below `dir`, never following links.
fn wipe_tree(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => wipe_tree(&path),
            Ok(m) if m.is_file() => wipe(&path),
            _ => {}
        }
    }
}

/// Runs the editor with the file as its last argument and waits for it.
fn run_editor(words: &[String], file: &Path) -> Result<(), Error> {
    let fail = |reason: &str| Error::Editor {
        cmd: clean_line(&words.join(" ")).into_owned(),
        reason: reason.into(),
    };
    let resolved = resolve_program(&words[0], std::env::var_os("PATH").as_deref());
    let status = Command::new(crate::ops::run::program_for(words[0].as_ref()))
        .args(editor_args(words, resolved.as_deref()))
        .arg(file)
        .status()
        .map_err(|_| fail("wasn't found or can't be run"))?;
    if status.success() {
        Ok(())
    } else {
        Err(fail("exited with an error"))
    }
}

/// Opens `path` in the editor and saves what the person wrote. When the
/// text can't be saved and `interactive`, asks to edit again, with their
/// text still in the editor.
pub fn edit(ctx: &mut Ctx, path: &str, interactive: bool) -> Result<SaveOutcome, Error> {
    let words = editor_words(&|name| std::env::var(name).ok())?;
    let editing: Editing = ops::open(ctx, path)?;
    let name = Path::new(&editing.path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "secret".into());
    // From before the copy exists until it is wiped, Ctrl-C and Ctrl-\ only
    // mark the edit cancelled: Klavo lets the editor finish, wipes the copy
    // (`copy` drops before `held`), and exits. A hang-up or terminate makes
    // the watcher wipe the copy and end Klavo at once; on Windows, closing
    // the console, logging off or shutting down wipes it before Windows
    // ends Klavo. Declared first, dropped last.
    let held = signals::hold(Hold::Edit);
    let stop = || held.received();
    let copy = TempCopy::create(&name, &editing.plain)?;
    // Dropped before `copy`: stops watching, then `copy` wipes itself.
    #[cfg(any(unix, windows))]
    let _watcher = copy.watch()?;
    loop {
        if stop() {
            return Err(Error::Cancelled);
        }
        let ran = run_editor(&words, copy.path());
        if stop() {
            return Err(Error::Cancelled);
        }
        ran?;
        let text = copy.read()?;
        match ops::save(ctx, &editing, &text) {
            Err(Error::EditedFileInvalid { reason }) if interactive => {
                // The question that follows is the next step.
                eprintln!(
                    "error: the edited text can't be saved: {}",
                    crate::term::clean_line(&reason)
                );
                if stop() || !ask_edit_again("Edit again?", &stop)? || stop() {
                    return Err(Error::Cancelled);
                }
            }
            other => return other,
        }
    }
}
