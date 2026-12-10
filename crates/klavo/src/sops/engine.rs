//! Running `sops` for the three things Klavo uses it for: decrypting a file
//! to stdout, encrypting from stdin, and re-keying a private copy.
//!
//! Every call gets its own private folder holding an explicit config, an
//! empty home and a temp folder, and a cleared environment, so `sops` never
//! reads the repository's `.sops.yaml`, the user's `SOPS_*` variables or
//! their home folder.

use super::{install, pin};
use crate::sops::format::{Format, Rules};
use crate::{Error, term};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// The most of `sops`'s stderr that is read to tell failures apart; the
/// rest is drained unread. Its stderr is never shown: messages about a
/// value can quote the plaintext.
const STDERR_READ_LIMIT: u64 = 64 * 1024;

/// `sops` as a name for its `--input-type` and `--output-type`.
pub fn type_name(format: Format) -> &'static str {
    match format {
        Format::Yaml => "yaml",
        Format::Json => "json",
        Format::Dotenv => "dotenv",
        Format::Ini => "ini",
        Format::Binary => "binary",
    }
}

fn extension(format: Format) -> &'static str {
    match format {
        Format::Yaml => "yaml",
        Format::Json => "json",
        Format::Dotenv => "env",
        Format::Ini => "ini",
        Format::Binary => "bin",
    }
}

/// Why `sops` didn't do what was asked. None of these carries anything
/// `sops` printed: its messages about a value can quote the plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SopsFailure {
    /// None of the given keys is a recipient of the file.
    NotARecipient,
    /// The file's values or metadata were changed after it was encrypted.
    Tampered,
    /// `sops` couldn't read its input in the format it was given.
    Unreadable { code: Option<i32> },
    /// The input already holds a `sops` section, so `sops` won't encrypt it.
    HasSopsSection { code: Option<i32> },
    /// `sops` failed for another reason; only its exit status is kept.
    Exited { code: Option<i32> },
    /// Klavo couldn't run `sops` or use what it returned. `detail` is
    /// Klavo's own text.
    Failed { detail: String },
}

impl SopsFailure {
    /// How `sops` ended, for a failure that came from `sops` itself.
    pub fn status(&self) -> Option<String> {
        match self {
            SopsFailure::Unreadable { code }
            | SopsFailure::HasSopsSection { code }
            | SopsFailure::Exited { code } => Some(match code {
                Some(code) => format!("exit status {code}"),
                None => "stopped by a signal".to_string(),
            }),
            _ => None,
        }
    }
}

impl std::fmt::Display for SopsFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SopsFailure::NotARecipient => f.write_str("none of your keys can open this file"),
            SopsFailure::Tampered => f.write_str("the file was changed after it was encrypted"),
            SopsFailure::Unreadable { .. } => f.write_str("sops couldn't read its input"),
            SopsFailure::HasSopsSection { .. } => {
                f.write_str("sops won't encrypt input that has a sops section")
            }
            SopsFailure::Exited { code: Some(code) } => {
                write!(f, "sops exited with status {code}")
            }
            SopsFailure::Exited { code: None } => f.write_str("sops was stopped by a signal"),
            SopsFailure::Failed { detail } => f.write_str(detail),
        }
    }
}

/// Private age keys in the form `sops` takes them: one `AGE-SECRET-KEY-1…`
/// per line.
pub struct AgeKeys(Zeroizing<String>);

impl AgeKeys {
    pub fn from_identities(identities: &[age::x25519::Identity]) -> AgeKeys {
        use age::secrecy::ExposeSecret;
        let mut joined = Zeroizing::new(String::with_capacity(identities.len() * 80));
        for (i, identity) in identities.iter().enumerate() {
            if i > 0 {
                joined.push('\n');
            }
            joined.push_str(identity.to_string().expose_secret());
        }
        AgeKeys(joined)
    }
}

impl std::fmt::Debug for AgeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AgeKeys(..)")
    }
}

/// A `sops` binary, ready to run.
#[derive(Debug, Clone)]
pub struct Sops {
    path: PathBuf,
}

/// One call's private folder: `home/` (empty), `tmp/`, `config.yaml`.
struct Scratch {
    dir: tempfile::TempDir,
}

impl Scratch {
    fn new(recipients: &[String], rules: &Rules) -> Result<Scratch, SopsFailure> {
        let io = |e: std::io::Error| SopsFailure::Failed {
            detail: format!("can't prepare a private folder for sops: {e}"),
        };
        let dir = tempfile::Builder::new()
            .prefix("klavo-sops-")
            .tempdir()
            .map_err(io)?;
        std::fs::create_dir(dir.path().join("home")).map_err(io)?;
        std::fs::create_dir(dir.path().join("tmp")).map_err(io)?;
        std::fs::write(
            dir.path().join("config.yaml"),
            config_yaml(recipients, rules),
        )
        .map_err(io)?;
        Ok(Scratch { dir })
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn tmp(&self) -> PathBuf {
        self.dir.path().join("tmp")
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("config.yaml")
    }
}

/// A YAML double-quoted string.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A config with one catch-all creation rule: the recipients and the
/// encryption rules Klavo decided, and nothing else.
fn config_yaml(recipients: &[String], rules: &Rules) -> String {
    let mut out = String::from("creation_rules:\n");
    out.push_str(&format!("  - age: {}\n", quoted(&recipients.join(","))));
    let strings = [
        ("unencrypted_suffix", &rules.unencrypted_suffix),
        ("encrypted_suffix", &rules.encrypted_suffix),
        ("unencrypted_regex", &rules.unencrypted_regex),
        ("encrypted_regex", &rules.encrypted_regex),
        (
            "unencrypted_comment_regex",
            &rules.unencrypted_comment_regex,
        ),
        ("encrypted_comment_regex", &rules.encrypted_comment_regex),
    ];
    for (name, value) in strings {
        if let Some(value) = value {
            out.push_str(&format!("    {name}: {}\n", quoted(value)));
        }
    }
    if rules.mac_only_encrypted {
        out.push_str("    mac_only_encrypted: true\n");
    }
    out
}

impl Sops {
    /// The `sops` at `path`.
    pub fn at(path: PathBuf) -> Sops {
        Sops { path }
    }

    /// The decrypted content of `file`.
    pub fn decrypt(
        &self,
        file: &Path,
        format: Format,
        keys: &AgeKeys,
    ) -> Result<Zeroizing<Vec<u8>>, SopsFailure> {
        // No rule is needed to decrypt, but the config must still be valid.
        let scratch = Scratch::new(&[], &Rules::default())?;
        let hint = std::fs::metadata(file).map(|m| m.len()).unwrap_or(0);
        let mut args = self.base_args(&scratch, "decrypt");
        args.extend(["--input-type".into(), type_name(format).into()]);
        args.extend(["--output-type".into(), type_name(format).into()]);
        args.push(file.as_os_str().to_owned());
        self.run(&scratch, &args, Some(keys), None, hint as usize)
    }

    /// `plain` encrypted for `recipients` under `rules`.
    pub fn encrypt(
        &self,
        plain: &[u8],
        format: Format,
        recipients: &[String],
        rules: &Rules,
    ) -> Result<String, SopsFailure> {
        let scratch = Scratch::new(recipients, rules)?;
        let name = scratch
            .dir
            .path()
            .join(format!("plain.{}", extension(format)));
        let mut args = self.base_args(&scratch, "encrypt");
        args.extend(["--input-type".into(), type_name(format).into()]);
        args.extend(["--output-type".into(), type_name(format).into()]);
        args.push("--filename-override".into());
        args.push(name.into_os_string());
        let out = self.run(&scratch, &args, None, Some(plain), plain.len() * 2 + 4096)?;
        text_of(out)
    }

    /// A copy of `file` re-keyed for `recipients`, leaving every encrypted
    /// value as it is. `file` itself is never touched.
    pub fn updatekeys(
        &self,
        file: &Path,
        format: Format,
        recipients: &[String],
        rules: &Rules,
        keys: &AgeKeys,
    ) -> Result<String, SopsFailure> {
        let scratch = Scratch::new(recipients, rules)?;
        let copy = scratch
            .dir
            .path()
            .join(format!("copy.{}", extension(format)));
        std::fs::copy(file, &copy).map_err(|e| SopsFailure::Failed {
            detail: format!("can't copy the file for sops: {e}"),
        })?;
        let mut args = self.base_args(&scratch, "updatekeys");
        args.push("-y".into());
        args.extend(["--input-type".into(), type_name(format).into()]);
        args.push(copy.clone().into_os_string());
        self.run(&scratch, &args, Some(keys), None, 0)?;
        let text = std::fs::read_to_string(&copy).map_err(|e| SopsFailure::Failed {
            detail: format!("can't read the re-keyed copy: {e}"),
        })?;
        Ok(text)
    }

    fn base_args(&self, scratch: &Scratch, command: &str) -> Vec<std::ffi::OsString> {
        vec![
            // sops checks for a newer release only on `--version`; passed on every call so none of them can go online.
            "--disable-version-check".into(),
            "--config".into(),
            scratch.config().into_os_string(),
            command.into(),
        ]
    }

    fn run(
        &self,
        scratch: &Scratch,
        args: &[std::ffi::OsString],
        keys: Option<&AgeKeys>,
        stdin: Option<&[u8]>,
        size_hint: usize,
    ) -> Result<Zeroizing<Vec<u8>>, SopsFailure> {
        let mut command = Command::new(&self.path);
        command.args(args).env_clear();
        for name in [
            "HOME",
            "XDG_CONFIG_HOME",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
        ] {
            command.env(name, scratch.home());
        }
        for name in ["TMPDIR", "TEMP", "TMP"] {
            command.env(name, scratch.tmp());
        }
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
        if let Some(keys) = keys {
            command.env("SOPS_AGE_KEY", keys.0.as_str());
        }
        command
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| SopsFailure::Failed {
            detail: format!(
                "can't run sops at {}: {e}",
                term::clean_line(&self.path.display().to_string())
            ),
        })?;
        let mut out_pipe = child.stdout.take().expect("stdout is piped");
        let mut err_pipe = child.stderr.take().expect("stderr is piped");
        let in_pipe = child.stdin.take();

        let (status, stdout, stderr, sent) = std::thread::scope(|scope| {
            let out = scope.spawn(move || read_zeroizing(&mut out_pipe, size_hint));
            let err = scope.spawn(move || {
                let buf = read_zeroizing(&mut (&mut err_pipe).take(STDERR_READ_LIMIT), 0)
                    .unwrap_or_default();
                let _ = std::io::copy(&mut err_pipe, &mut std::io::sink());
                buf
            });
            let writer = match (in_pipe, stdin) {
                (Some(mut pipe), Some(data)) => Some(scope.spawn(move || pipe.write_all(data))),
                _ => None,
            };
            let status = child.wait();
            let panicked = || std::io::Error::other("a reader thread panicked");
            (
                status,
                out.join().unwrap_or_else(|_| Err(panicked())),
                err.join().unwrap_or_default(),
                match writer {
                    Some(w) => w.join().unwrap_or_else(|_| Err(panicked())),
                    None => Ok(()),
                },
            )
        });
        let status = status.map_err(|e| SopsFailure::Failed {
            detail: format!("can't wait for sops: {e}"),
        })?;
        outcome(status.success(), status.code(), &stderr, stdout, sent)
    }
}

/// What a finished call comes to. A failed `sops` is told apart by its
/// stderr, which is then dropped; if it exited cleanly, a pipe that broke
/// on Klavo's side still fails the call, so a short read or write is never
/// taken for a result. Only the error kind is reported, never any data.
fn outcome(
    success: bool,
    code: Option<i32>,
    stderr: &[u8],
    stdout: std::io::Result<Zeroizing<Vec<u8>>>,
    sent: std::io::Result<()>,
) -> Result<Zeroizing<Vec<u8>>, SopsFailure> {
    if !success {
        return Err(classify(code, stderr));
    }
    let out = stdout.map_err(|e| SopsFailure::Failed {
        detail: format!("couldn't read sops's output: {:?}", e.kind()),
    })?;
    sent.map_err(|e| SopsFailure::Failed {
        detail: format!("couldn't send the input to sops: {:?}", e.kind()),
    })?;
    Ok(out)
}

fn text_of(bytes: Zeroizing<Vec<u8>>) -> Result<String, SopsFailure> {
    String::from_utf8(bytes.to_vec()).map_err(|_| SopsFailure::Failed {
        detail: "sops produced output that isn't text".into(),
    })
}

/// Reads everything into a buffer that is wiped when dropped. When it fills
/// up, the data moves to a bigger wiped buffer and the old one is wiped, so
/// no stray copy is left behind.
fn read_zeroizing(reader: &mut impl Read, hint: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(hint.max(4096)));
    let mut chunk = Zeroizing::new([0u8; 16 * 1024]);
    loop {
        let n = match reader.read(&mut chunk[..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if out.capacity() - out.len() < n {
            let mut bigger = Zeroizing::new(Vec::with_capacity(out.capacity() * 2 + n));
            bigger.extend_from_slice(&out);
            out = bigger;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// `sops`'s exit `code` for `classify`: 203 is its "already encrypted".
const ALREADY_ENCRYPTED: i32 = 203;

/// What kind of failure `sops` reported. Its stderr is only searched, never
/// copied: it can quote the plaintext.
fn classify(code: Option<i32>, stderr: &[u8]) -> SopsFailure {
    let says = |text: &str| stderr.windows(text.len()).any(|w| w == text.as_bytes());
    if code == Some(128) && says("did not match any of the recipients") {
        return SopsFailure::NotARecipient;
    }
    if says("message authentication failed")
        || says("MAC mismatch")
        || says("Error decrypting tree")
        || says("Could not decrypt value")
    {
        return SopsFailure::Tampered;
    }
    if code == Some(ALREADY_ENCRYPTED) {
        return SopsFailure::HasSopsSection { code };
    }
    if says("Error unmarshalling") {
        return SopsFailure::Unreadable { code };
    }
    SopsFailure::Exited { code }
}

/// Resolves a `Sops` the first time it is needed, then keeps it.
pub struct LazySops<'a> {
    sops: Option<Sops>,
    init: Box<dyn FnMut() -> Result<Sops, Error> + 'a>,
}

impl<'a> LazySops<'a> {
    pub fn ready(sops: Sops) -> LazySops<'a> {
        LazySops {
            sops: Some(sops),
            init: Box::new(|| unreachable!("a ready Sops is never resolved again")),
        }
    }

    pub fn new(init: Box<dyn FnMut() -> Result<Sops, Error> + 'a>) -> LazySops<'a> {
        LazySops { sops: None, init }
    }

    pub fn get(&mut self) -> Result<&Sops, Error> {
        if self.sops.is_none() {
            self.sops = Some((self.init)()?);
        }
        Ok(self.sops.as_ref().expect("just resolved"))
    }
}

/// The `sops` to use: the one `KLAVO_SOPS` names, else the pinned release in
/// Klavo's folder, downloaded first if it isn't there. `on_download` gets the
/// release and its size just before a download starts.
pub fn resolve(on_download: &mut dyn FnMut(&pin::Pin, u64)) -> Result<Sops, Error> {
    if let Some(path) = std::env::var_os("KLAVO_SOPS").filter(|p| !p.is_empty()) {
        return Ok(Sops::at(install::from_override(Path::new(&path))?));
    }
    let release = pin::current()?;
    let home = install::klavo_home()?;
    let source = install::Source::from_env();
    let path = install::install(&home, &release, &source, &mut |size| {
        on_download(&release, size)
    })?;
    Ok(Sops::at(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    fn bytes(text: &str) -> std::io::Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(text.as_bytes().to_vec()))
    }

    #[test]
    fn a_read_error_after_a_clean_exit_fails_the_call() {
        let broken = Err(Error::new(ErrorKind::UnexpectedEof, "secret-ish text"));
        let err = outcome(true, Some(0), b"", broken, Ok(())).unwrap_err();
        let SopsFailure::Failed { detail } = err else {
            panic!("expected Failed")
        };
        assert!(detail.contains("UnexpectedEof") && !detail.contains("secret"));
    }

    #[test]
    fn a_write_error_after_a_clean_exit_fails_the_call() {
        let sent = Err(Error::from(ErrorKind::BrokenPipe));
        assert!(matches!(
            outcome(true, Some(0), b"", bytes("x"), sent),
            Err(SopsFailure::Failed { .. })
        ));
    }

    #[test]
    fn sops_own_failure_wins_over_pipe_errors() {
        let sent = Err(Error::from(ErrorKind::BrokenPipe));
        let read = Err(Error::from(ErrorKind::UnexpectedEof));
        let err = outcome(false, Some(1), b"bad thing happened", read, sent).unwrap_err();
        assert_eq!(err, SopsFailure::Exited { code: Some(1) });
    }

    #[test]
    fn failures_are_told_apart_without_their_text() {
        let cases: [(Option<i32>, &str, SopsFailure); 7] = [
            (
                Some(128),
                "0 successful groups required, got 0: did not match any of the recipients",
                SopsFailure::NotARecipient,
            ),
            (Some(51), "MAC mismatch", SopsFailure::Tampered),
            (
                Some(25),
                "Error decrypting tree: Error walking tree: Could not decrypt value: x",
                SopsFailure::Tampered,
            ),
            (
                Some(203),
                "The file you have provided contains a top-level entry called 'sops'",
                SopsFailure::HasSopsSection { code: Some(203) },
            ),
            (
                Some(2),
                "Error unmarshalling file: secret",
                SopsFailure::Unreadable { code: Some(2) },
            ),
            (Some(7), "secret", SopsFailure::Exited { code: Some(7) }),
            (None, "", SopsFailure::Exited { code: None }),
        ];
        for (code, stderr, want) in cases {
            assert_eq!(classify(code, stderr.as_bytes()), want, "{stderr}");
        }
    }

    #[test]
    fn a_clean_run_returns_the_output() {
        assert_eq!(
            &**outcome(true, Some(0), b"", bytes("ok"), Ok(())).unwrap(),
            b"ok"
        );
    }
}
