//! `klavo edit`: the decrypted text in a private temp file, the person's
//! editor, and the temp file wiped on every way out.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use zeroize::{Zeroize, Zeroizing};

use super::prompt::ask_edit_again;
use super::signals::{self, Hold};
use crate::Error;
use crate::ops::{self, Ctx, Editing, SaveOutcome};
use crate::term::clean_line;

fn io(path: &Path, source: std::io::Error) -> Error {
    Error::Io {
        path: clean_line(&path.display().to_string()).into_owned(),
        source,
    }
}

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
            .map_err(|e| io(&std::env::temp_dir(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
                .map_err(|e| io(dir.path(), e))?;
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
        let mut f = options.open(&copy.file).map_err(|e| io(&copy.file, e))?;
        f.write_all(text.as_bytes())
            .and_then(|_| f.flush())
            .map_err(|e| io(&copy.file, e))?;
        Ok(copy)
    }

    pub fn path(&self) -> &Path {
        &self.file
    }

    /// The file's text now, in a buffer that is wiped when dropped.
    pub fn read(&self) -> Result<Zeroizing<String>, Error> {
        let mut f = File::open(&self.file).map_err(|e| io(&self.file, e))?;
        let len = f.metadata().map_err(|e| io(&self.file, e))?.len() as usize;
        // Sized once, so reading never leaves a copy behind in a freed buffer.
        let mut buf = Zeroizing::new(vec![0u8; len]);
        f.read_exact(&mut buf).map_err(|e| io(&self.file, e))?;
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

/// Overwrites a file with zeros, then deletes it. Best effort.
fn wipe(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.is_file() {
            if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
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
        }
    }
    let _ = fs::remove_file(path);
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

/// Runs the editor with the file as its last argument and waits for it.
fn run_editor(words: &[String], file: &Path) -> Result<(), Error> {
    let fail = |reason: &str| Error::Editor {
        cmd: clean_line(&words.join(" ")).into_owned(),
        reason: reason.into(),
    };
    let status = Command::new(crate::ops::run::program_for(words[0].as_ref()))
        .args(&words[1..])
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
