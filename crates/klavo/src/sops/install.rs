//! Finding `sops`, and installing the pinned release once.
//!
//! The release is downloaded over HTTPS, or copied from a folder someone
//! downloaded it into, hashed while it streams in, and installed only if
//! its SHA-256 is the pinned one. The hash is checked on install and again
//! on every use, so a file swapped afterwards is refused.

use super::pin::{self, Pin};
use crate::Error;
use crate::term;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// Where releases are downloaded from unless `KLAVO_SOPS_MIRROR` says otherwise.
const DEFAULT_BASE_URL: &str = "https://github.com/getsops/sops/releases/download";

/// The most Klavo reads from a download: far above any real release.
const MAX_DOWNLOAD: u64 = 200 * 1024 * 1024;

/// How long the whole body may take to arrive. 15 minutes allows about
/// 55 KB/s for the roughly 48 MB release file; a server that stalls after
/// its headers is given up on after that.
const BODY_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Unfinished downloads older than this are leftovers of a crashed run.
const STALE_PART: Duration = Duration::from_secs(60 * 60);

/// Where to get the release file from.
#[derive(Debug, Clone)]
pub enum Source {
    /// A server: `<base_url>/v<version>/<asset>`.
    Url(String),
    /// A folder holding the release file under its own name:
    /// `<folder>/<asset>`.
    Folder(PathBuf),
}

impl Default for Source {
    fn default() -> Source {
        Source::Url(DEFAULT_BASE_URL.to_string())
    }
}

impl Source {
    /// The official releases, or what `KLAVO_SOPS_MIRROR` names.
    pub fn from_env() -> Source {
        match std::env::var("KLAVO_SOPS_MIRROR") {
            Ok(value) if !value.trim().is_empty() => Source::parse(&value),
            _ => Source::default(),
        }
    }

    /// A `KLAVO_SOPS_MIRROR` value: an absolute path is a folder, anything
    /// else a base URL.
    pub fn parse(value: &str) -> Source {
        let value = value.trim();
        if Path::new(value).is_absolute() {
            Source::Folder(PathBuf::from(value))
        } else {
            Source::Url(value.to_string())
        }
    }
}

/// Klavo's own folder: `KLAVO_HOME`, else `.klavo` in the home folder.
pub fn klavo_home() -> Result<PathBuf, Error> {
    if let Some(dir) = std::env::var_os("KLAVO_HOME").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    match home::home_dir() {
        Some(dir) => Ok(dir.join(".klavo")),
        None => Err(Error::CantUse {
            path: "~/.klavo".into(),
            reason: "Klavo can't find your home folder: set KLAVO_HOME to a folder Klavo may use"
                .into(),
        }),
    }
}

/// Where the pinned release lives once installed.
pub fn installed_path(home: &Path, pin: &Pin) -> PathBuf {
    let exe = if cfg!(windows) { "sops.exe" } else { "sops" };
    home.join("sops").join(pin.version).join(exe)
}

/// The installed `sops`, downloading it first if it isn't there yet.
/// `on_download` gets the download's size in bytes, once, just before the
/// body is read.
pub fn install(
    home: &Path,
    pin: &Pin,
    source: &Source,
    on_download: &mut dyn FnMut(u64),
) -> Result<PathBuf, Error> {
    install_with_cap(home, pin, source, on_download, MAX_DOWNLOAD)
}

/// [`install`] with a shorter limit on how long the body may take, for tests.
#[doc(hidden)]
pub fn install_with_body_timeout(
    home: &Path,
    pin: &Pin,
    source: &Source,
    on_download: &mut dyn FnMut(u64),
    body_timeout: Duration,
) -> Result<PathBuf, Error> {
    install_with_limits(home, pin, source, on_download, MAX_DOWNLOAD, body_timeout)
}

/// [`install`] with a lower size limit, for tests.
#[doc(hidden)]
pub fn install_with_cap(
    home: &Path,
    pin: &Pin,
    source: &Source,
    on_download: &mut dyn FnMut(u64),
    max_bytes: u64,
) -> Result<PathBuf, Error> {
    install_with_limits(home, pin, source, on_download, max_bytes, BODY_TIMEOUT)
}

fn install_with_limits(
    home: &Path,
    pin: &Pin,
    source: &Source,
    on_download: &mut dyn FnMut(u64),
    max_bytes: u64,
    body_timeout: Duration,
) -> Result<PathBuf, Error> {
    let dest = installed_path(home, pin);
    if dest.is_file() {
        verify_installed(&dest, pin)?;
        return Ok(dest);
    }
    let dir = dest.parent().expect("the path has a parent").to_path_buf();
    create_private_dir(&dir)?;
    remove_stale_parts(&dir);

    let official = format!("{DEFAULT_BASE_URL}/v{}/{}", pin.version, pin.asset);
    let from = match source {
        Source::Url(base) => format!(
            "{}/v{}/{}",
            base.trim_end_matches('/'),
            pin.version,
            pin.asset
        ),
        Source::Folder(dir) => dir.join(pin.asset).display().to_string(),
    };
    let shown = shown_url(&from);
    let fail = |cause: &str| Error::SopsDownload {
        version: pin.version.to_string(),
        from: shown.clone(),
        url: official.clone(),
        sha256: pin.sha256.to_string(),
        cause: term::clean_line(&without_userinfo(cause, &from)).into_owned(),
    };
    let too_big = || {
        fail(&format!(
            "the file is larger than the {} MiB Klavo accepts",
            max_bytes / (1024 * 1024)
        ))
    };

    let (length, mut reader): (Option<u64>, Box<dyn Read>) = match source {
        Source::Url(_) => {
            let response = agent(body_timeout)
                .get(&from)
                .call()
                .map_err(|e| fail(&e.to_string()))?;
            let length = response.body().content_length();
            (length, Box::new(response.into_body().into_reader()))
        }
        Source::Folder(_) => {
            let file = fs::File::open(&from).map_err(|e| fail(&e.to_string()))?;
            let length = file.metadata().map_err(|e| fail(&e.to_string()))?.len();
            (Some(length), Box::new(file))
        }
    };
    if length.is_some_and(|n| n > max_bytes) {
        return Err(too_big());
    }
    on_download(length.unwrap_or(0));

    let part = Part::new(&dir);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part.path)
        .map_err(|e| io_error(&part.path, e))?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| fail(&e.to_string()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes {
            return Err(too_big());
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n])
            .map_err(|e| io_error(&part.path, e))?;
    }
    let actual = format!("{:x}", hasher.finalize());
    if actual != pin.sha256 {
        return Err(Error::SopsChecksum {
            url: shown,
            expected: pin.sha256.to_string(),
            actual,
        });
    }
    file.flush().map_err(|e| io_error(&part.path, e))?;
    // On disk before it gets its final name, so a crash can't leave a
    // truncated `sops` there.
    file.sync_all().map_err(|e| io_error(&part.path, e))?;
    drop(file);
    make_executable(&part.path)?;

    // Another process may have finished first: its file is as good as ours.
    match fs::rename(&part.path, &dest) {
        Ok(()) => Ok(dest),
        Err(_) if dest.is_file() => {
            verify_installed(&dest, pin)?;
            Ok(dest)
        }
        Err(e) => Err(io_error(&dest, e)),
    }
}

/// Streams the installed file through SHA-256 and checks it is the pinned
/// release.
fn verify_installed(path: &Path, pin: &Pin) -> Result<(), Error> {
    let mut file = fs::File::open(path).map_err(|e| io_error(path, e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| io_error(path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = format!("{:x}", hasher.finalize());
    if actual != pin.sha256 {
        return Err(Error::SopsChanged {
            path: term::clean_line(&path.display().to_string()).into_owned(),
            expected: pin.sha256.to_string(),
            actual,
        });
    }
    Ok(())
}

/// `url` without a `user:password@` part, cleaned for the terminal.
fn shown_url(url: &str) -> String {
    term::clean_line(&without_userinfo(url, url)).into_owned()
}

/// `text` with the `user:password@` of `url`, if it has one, taken out.
fn without_userinfo(text: &str, url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else {
        return text.to_string();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    match authority.rfind('@') {
        Some(at) => text.replace(&authority[..=at], ""),
        None => text.to_string(),
    }
}

/// An unfinished download, removed when dropped unless it was renamed away.
struct Part {
    path: PathBuf,
}

impl Part {
    fn new(dir: &Path) -> Part {
        Part {
            path: dir.join(format!(".sops-{:016x}.part", rand::random::<u64>())),
        }
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn agent(body_timeout: Duration) -> ureq::Agent {
    // Newer rustls versions mark this provider deprecated for lacking
    // post-quantum key exchange, which a checksum-pinned download doesn't need.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(provider)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .timeout_recv_body(Some(body_timeout))
        .build()
        .into()
}

fn io_error(path: &Path, source: std::io::Error) -> Error {
    Error::Io {
        path: path.display().to_string(),
        source,
    }
}

fn create_private_dir(dir: &Path) -> Result<(), Error> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|e| io_error(dir, e))
}

fn make_executable(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|e| io_error(path, e))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Removes unfinished downloads that nobody can still be writing.
fn remove_stale_parts(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !(name.starts_with(".sops-") && name.ends_with(".part")) {
            continue;
        }
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > STALE_PART);
        if old {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Checks the `sops` the user chose with `KLAVO_SOPS`: it must run and be
/// 3.13.2 or newer. Each path is checked once per process.
pub fn from_override(path: &Path) -> Result<PathBuf, Error> {
    static CHECKED: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);
    let bad = |problem: String| Error::SopsOverride {
        path: term::clean_line(&path.display().to_string()).into_owned(),
        problem,
    };
    if !path.is_absolute() {
        return Err(bad(
            "it isn't a full path, so it would be looked up from the current folder".into(),
        ));
    }
    let mut checked = CHECKED.lock().unwrap_or_else(|e| e.into_inner());
    if checked.as_ref().is_some_and(|set| set.contains(path)) {
        return Ok(path.to_path_buf());
    }
    if !path.is_file() {
        return Err(bad("there is no file there".into()));
    }
    let mut command = Command::new(path);
    command
        // The flag stops sops checking online for a newer release.
        .args(["--version", "--disable-version-check"])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    let output = command
        .output()
        .map_err(|e| bad(format!("it can't be run ({e})")))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first = stdout.lines().next().unwrap_or("").trim();
    let version = first
        .strip_prefix("sops ")
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(parse_version);
    let Some((numbers, text)) = version else {
        return Err(bad(format!(
            "it doesn't look like sops: `--version` printed `{}`",
            term::clean_line(&first.chars().take(80).collect::<String>())
        )));
    };
    let (minimum, _) = parse_version(pin::MINIMUM).expect("the minimum is a version");
    if numbers < minimum {
        return Err(bad(format!(
            "it is sops {text}, and Klavo needs {} or newer",
            pin::MINIMUM
        )));
    }
    checked
        .get_or_insert_with(HashSet::new)
        .insert(path.to_path_buf());
    Ok(path.to_path_buf())
}

/// `3.13.3` (or `3.13.3-rc1`) as numbers, with the text that was read.
fn parse_version(text: &str) -> Option<([u64; 3], String)> {
    let core: String = text
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = core.split('.');
    let mut numbers = [0u64; 3];
    for slot in &mut numbers {
        *slot = parts.next()?.parse().ok()?;
    }
    Some((numbers, core))
}
