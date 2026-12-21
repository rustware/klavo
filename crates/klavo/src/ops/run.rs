//! `run`: the secrets of your groups as environment variables, and the
//! child that gets them.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::Ctx;
use super::crypt::{self, Refused};
use crate::Error;
use crate::files::{self, FileState};
use crate::sops::format::stores::is_enc;
use crate::sops::format::{Entry, Format, Node, PlainDoc, Scalar, SopsFile};
use crate::sops::{AgeKeys, SopsFailure};
use crate::suggest;
use crate::term::clean_line;

/// What the child gets, and what Klavo left out.
pub struct Env {
    pub vars: Vec<(String, Zeroizing<String>)>,
    /// Things that were skipped or need attention. Paths and names only.
    pub notes: Vec<String>,
}

impl std::fmt::Debug for Env {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Env")
            .field(
                "names",
                &self.vars.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .field("notes", &self.notes)
            .finish()
    }
}

/// Names that change how programs start or where they connect. A trailing
/// `*` means prefix, a leading `*` means suffix. The list is best effort:
/// it can't know every program, and broad prefixes (`RUBY*`, `AWS_*`,
/// `DOCKER_*`, `CARGO_*`) would block real secrets.
const DENIED: &[&str] = &[
    "PATH",
    "HOME",
    "ENV",
    "BASH_ENV",
    "BASH_*",
    "BASHOPTS",
    "SHELLOPTS",
    "SHELL",
    "IFS",
    "PS0",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "PROMPT",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "CDPATH",
    "INPUTRC",
    "LD_*",
    "DYLD_*",
    "GCONV_PATH",
    "LOCPATH",
    "NODE_*",
    "NPM_CONFIG_SCRIPT_SHELL",
    "NPM_CONFIG_USERCONFIG",
    "NPM_CONFIG_GLOBALCONFIG",
    "NPM_CONFIG_NODE_OPTIONS",
    "YARN_YARN_PATH",
    "KUBECONFIG",
    "DOCKER_CONFIG",
    "AWS_CONFIG_FILE",
    "PYTHON*",
    "BROWSER",
    "LUA_INIT*",
    "RUBYOPT",
    "RUBYLIB",
    "PERLLIB",
    "PERL5*",
    "JAVA_TOOL_OPTIONS",
    "*JAVA_OPTIONS",
    "CLASSPATH",
    "MAVEN_OPTS",
    "GRADLE_OPTS",
    "DOTNET_STARTUP_HOOKS",
    "CORECLR_*",
    "COMPLUS_*",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "MAKEFILES",
    "MAKEFLAGS",
    "BUNDLE_GEMFILE",
    "GOFLAGS",
    "ERL_AFLAGS",
    "ERL_ZFLAGS",
    "ELIXIR_ERL_OPTIONS",
    "LESSOPEN",
    "LESSCLOSE",
    "PAGER",
    "MANPAGER",
    "EDITOR",
    "VISUAL",
    "TERMINFO*",
    "GIT_*",
    "SSH_*",
    "*_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GNUPGHOME",
    "SOPS_*",
    "KLAVO_*",
    "TMPDIR",
    "XDG_*",
    "COMSPEC",
    "PATHEXT",
    "PSMODULEPATH",
];

/// Whether this can be the name of an environment variable that shells and
/// interpreters treat as a plain variable: `[A-Za-z_][A-Za-z0-9_]*`.
pub fn usable_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether `klavo run` refuses to set this name (case-insensitive).
pub fn denied(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    DENIED.iter().any(|pat| {
        if let Some(prefix) = pat.strip_suffix('*') {
            name.starts_with(prefix)
        } else if let Some(suffix) = pat.strip_prefix('*') {
            name.ends_with(suffix)
        } else {
            name == *pat
        }
    })
}

type Vars = Vec<(String, Zeroizing<String>)>;

/// Removes matching surrounding quotes; `"…"` also unescapes `\n`, `\"`
/// and `\\`. Unquoted values lose trailing whitespace.
fn dotenv_value(raw: &str) -> Zeroizing<String> {
    let b = raw.as_bytes();
    if b.len() >= 2 && b[0] == b[b.len() - 1] {
        let inner = &raw[1..raw.len() - 1];
        match b[0] {
            b'\'' => return Zeroizing::new(inner.to_string()),
            b'"' => {
                let mut out = Zeroizing::new(String::with_capacity(inner.len()));
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    if c != '\\' {
                        out.push(c);
                        continue;
                    }
                    match chars.next() {
                        Some('n') => out.push('\n'),
                        Some('"') => out.push('"'),
                        Some('\\') => out.push('\\'),
                        Some(other) => {
                            out.push('\\');
                            out.push(other);
                        }
                        None => out.push('\\'),
                    }
                }
                return out;
            }
            _ => {}
        }
    }
    Zeroizing::new(raw.trim_end().to_string())
}

fn scalar_text(s: &Scalar) -> Zeroizing<String> {
    Zeroizing::new(match s {
        Scalar::Str(v) | Scalar::Time(v) => v.clone(),
        Scalar::Int(i) => i.to_string(),
        Scalar::Bool(b) => b.to_string(),
        Scalar::Float(_) => String::from_utf8_lossy(&s.sops_bytes()).into_owned(),
        Scalar::Null => String::new(),
    })
}

fn is_k8s_secret(top: &[Entry]) -> bool {
    top.iter().any(|e| {
        matches!(e, Entry::Pair(k, Node::Scalar(Scalar::Str(v))) if k == "kind" && v == "Secret")
    })
}

fn push_var(
    out: &mut Vars,
    notes: &mut Vec<String>,
    path: &str,
    name: &str,
    value: Zeroizing<String>,
) -> Result<(), Error> {
    let shown = || clean_line(path).into_owned();
    if !usable_name(name) {
        notes.push(format!(
            "`{}` in `{}` isn't a valid variable name (letters, digits and `_`, not starting with a digit), so it was skipped",
            clean_line(name),
            clean_line(path)
        ));
        return Ok(());
    }
    if denied(name) {
        return Err(Error::DeniedName {
            file: shown(),
            name: clean_line(name).into_owned(),
        });
    }
    if value.contains('\0') {
        return Err(Error::BadEnvValue {
            file: shown(),
            name: clean_line(name).into_owned(),
        });
    }
    if out.iter().any(|(n, _)| n == name) {
        // Both come from this one file.
        return Err(Error::NameConflict {
            name: clean_line(name).into_owned(),
            files: (shown(), shown()),
        });
    }
    out.push((name.to_string(), value));
    Ok(())
}

/// What `run` takes from one entry of a file's top level.
enum Pick<'a> {
    /// A variable, before its name is checked. `base64`: a Kubernetes
    /// `data` value.
    Var {
        name: &'a str,
        value: &'a Scalar,
        base64: bool,
    },
    /// A key whose value isn't a single value.
    Nested(&'a str),
    /// A Kubernetes `data` or `stringData` that isn't a set of keys.
    NotKeys(&'a str),
}

/// What `run` takes from a file's top level, in file order: as a
/// Kubernetes Secret (`secret`), the keys under `data` and `stringData`;
/// otherwise every top-level key. The one walk behind [`values_of`] and
/// [`variable_names`].
fn picks(top: &[Entry], secret: bool) -> Vec<Pick<'_>> {
    let mut out = Vec::new();
    for entry in top {
        let Entry::Pair(key, node) = entry else {
            continue;
        };
        if !secret {
            out.push(match node {
                Node::Scalar(value) => Pick::Var {
                    name: key,
                    value,
                    base64: false,
                },
                _ => Pick::Nested(key),
            });
            continue;
        }
        let base64 = match key.as_str() {
            "data" => true,
            "stringData" => false,
            _ => continue,
        };
        let Node::Map(items) = node else {
            if !matches!(node, Node::Scalar(Scalar::Null)) {
                out.push(Pick::NotKeys(key));
            }
            continue;
        };
        for item in items {
            match item {
                Entry::Pair(name, Node::Scalar(value)) => out.push(Pick::Var {
                    name,
                    value,
                    base64,
                }),
                Entry::Pair(name, _) => out.push(Pick::Nested(name)),
                _ => {}
            }
        }
    }
    out
}

/// The variables one decrypted file holds, and notes on what was skipped.
/// `path` only names the file in errors and notes.
///
/// Dotenv files give their lines; YAML and JSON give their top-level scalar
/// keys (nested ones are skipped with a note); a Kubernetes Secret gives
/// `data` (base64-decoded) and `stringData`.
pub fn values_of(doc: &PlainDoc, path: &str) -> Result<(Vars, Vec<String>), Error> {
    let shown = clean_line(path).into_owned();
    let mut vars = Vars::new();
    let mut notes = Vec::new();
    let Node::Map(top) = &doc.tree else {
        notes.push(format!(
            "`{shown}` has no keys and values at its top level, so it was skipped"
        ));
        return Ok((vars, notes));
    };
    let k8s = doc.format != Format::Dotenv && is_k8s_secret(top);
    for pick in picks(top, k8s) {
        let (name, value, base64) = match pick {
            Pick::Var {
                name,
                value,
                base64,
            } => (name, value, base64),
            Pick::Nested(name) => {
                notes.push(format!(
                    "`{}` in `{shown}` is nested, so it was skipped",
                    clean_line(name)
                ));
                continue;
            }
            Pick::NotKeys(key) => {
                notes.push(format!(
                    "`{}` in `{shown}` isn't a set of keys, so it was skipped",
                    clean_line(key)
                ));
                continue;
            }
        };
        let text = scalar_text(value);
        let value = if base64 {
            let decoded = STANDARD
                .decode(text.trim())
                .map(Zeroizing::new)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok());
            match decoded {
                Some(v) => Zeroizing::new(v),
                None => {
                    notes.push(format!(
                        "`{}` in `{shown}` isn't base64 text, so it was skipped",
                        clean_line(name)
                    ));
                    continue;
                }
            }
        } else if doc.format == Format::Dotenv {
            dotenv_value(&text)
        } else {
            text
        };
        push_var(&mut vars, &mut notes, path, name, value)?;
    }
    Ok((vars, notes))
}

/// The names `run` would set from a file, read from its encrypted `tree`
/// without decrypting anything: what [`values_of`] selects, kept only when
/// it is a usable name that isn't denied, once each, in file order. A
/// Kubernetes `data` value that isn't base64 can only be told once it is
/// decrypted, so its name counts.
///
/// Whether a file is a Kubernetes Secret depends on its `kind`. When sops
/// encrypted that too, it can't be told, so the names of both readings
/// count: more names rather than a variable nobody was shown.
pub fn variable_names(tree: &Node, format: Format) -> Vec<String> {
    let Node::Map(top) = tree else {
        return Vec::new();
    };
    let readings: &[bool] = if format == Format::Dotenv {
        &[false]
    } else if is_k8s_secret(top) {
        &[true]
    } else if kind_is_encrypted(top) {
        &[true, false]
    } else {
        &[false]
    };
    let mut names: Vec<String> = Vec::new();
    for &secret in readings {
        for pick in picks(top, secret) {
            if let Pick::Var { name, .. } = pick
                && usable_name(name)
                && !denied(name)
                && !names.iter().any(|n| n == name)
            {
                names.push(name.to_string());
            }
        }
    }
    names
}

fn kind_is_encrypted(top: &[Entry]) -> bool {
    top.iter().any(
        |e| matches!(e, Entry::Pair(k, Node::Scalar(Scalar::Str(v))) if k == "kind" && is_enc(v)),
    )
}

/// Why `run` stops at a file whose decrypted text has more variables than
/// its encrypted file shows.
const HIDDEN_VARIABLES: &str = "its decrypted text holds variables its encrypted file doesn't show, so it may have been tampered with";

/// The fixed reason a file of your groups stops `run`.
fn stop(path: &str, reason: &str) -> Error {
    Error::CantUse {
        path: clean_line(path).into_owned(),
        reason: reason.to_string(),
    }
}

/// The secrets of the files in your groups and your personal folder, as
/// variables. `groups` narrows the groups (already split on `,`); naming a
/// group you aren't in is an error. Your personal files are always read.
pub fn env_for(ctx: &mut Ctx, groups: &[String]) -> Result<Env, Error> {
    let cfg = ctx.ws.load()?.ok_or(Error::NoSopsYaml)?;
    let klavo = cfg.klavo().cloned().ok_or(Error::NoKlavoSection)?;
    let scanned = files::scan(ctx.ws, &cfg)?;
    // `sops` may have to be downloaded: when a file may be decrypted, that
    // comes before any approval.
    let readable = |file: &files::SecretFile| {
        (file.owner.is_some()
            || file
                .group
                .as_ref()
                .is_some_and(|g| groups.is_empty() || groups.contains(g)))
            && matches!(file.format, Format::Yaml | Format::Json | Format::Dotenv)
            && matches!(
                file.state,
                FileState::UpToDate
                    | FileState::UnknownRecipients { .. }
                    | FileState::NeedsSync { .. }
            )
    };
    let sops = match scanned.iter().any(readable) {
        true => Some(ctx.sops.get()?.clone()),
        false => None,
    };
    let ids = ctx
        .unlock
        .identities(&klavo.people, ctx.key, &mut *ctx.prompt)?;
    let mine: Vec<String> = ids.iter().map(|i| i.to_public().to_string()).collect();
    let keys = AgeKeys::from_identities(&ids);
    let is_mine = |group: &str| klavo.recipients(group).iter().any(|r| mine.contains(r));
    // Your own personal files are always read; nobody else's are.
    let is_my_personal = |f: &files::SecretFile| {
        f.owner.is_some()
            && klavo
                .recipients_for(&f.path)
                .iter()
                .any(|r| mine.contains(r))
    };
    let you = klavo
        .people
        .iter()
        .map(|p| (&p.name, &p.age))
        .chain(klavo.machines.iter().map(|m| (&m.name, &m.age)))
        .find(|(_, age)| mine.contains(age))
        .map(|(n, _)| clean_line(n).into_owned())
        .unwrap_or_else(|| "you".to_string());

    let mut notes = Vec::new();
    let wanted: Vec<String> = if groups.is_empty() {
        let own: Vec<String> = klavo
            .groups
            .iter()
            .filter(|g| is_mine(&g.name))
            .map(|g| g.name.clone())
            .collect();
        let personal = scanned.iter().any(|f| is_my_personal(f));
        if own.is_empty() && !personal {
            notes.push("you aren't in any group, so no secrets were loaded".to_string());
        }
        own
    } else {
        for g in groups {
            if !klavo.groups.iter().any(|k| &k.name == g) {
                return Err(Error::UnknownGroup {
                    name: clean_line(g).into_owned(),
                    did_you_mean: suggest::closest(g, klavo.groups.iter().map(|k| k.name.as_str()))
                        .map(|s| clean_line(s).into_owned()),
                });
            }
            if !is_mine(g) {
                return Err(Error::NotAMemberOf {
                    group: clean_line(g).into_owned(),
                });
            }
        }
        groups.to_vec()
    };

    let mut vars = Vars::new();
    let mut origin: Vec<String> = Vec::new(); // the file of each var
    for file in scanned {
        let personal = is_my_personal(&file);
        let in_wanted = file
            .group
            .as_deref()
            .is_some_and(|g| wanted.iter().any(|w| w == g));
        if !personal && !in_wanted {
            continue;
        }
        let Some(group) = file.label() else { continue };
        let group = group.as_str();
        let shown = clean_line(&file.path).into_owned();
        let non_age = |unchecked_syntax| {
            let why = crate::files::non_age_reason(unchecked_syntax);
            format!("`{shown}` {why}, so it was skipped")
        };
        match &file.state {
            FileState::NonAge { unchecked_syntax } => {
                notes.push(non_age(*unchecked_syntax));
                continue;
            }
            FileState::NotManaged | FileState::NoGroup => continue,
            FileState::Refused { reason } => {
                notes.push(format!("`{shown}` was skipped: {reason}"));
                continue;
            }
            FileState::Plaintext => {
                return Err(Error::PlaintextInGroup { path: shown });
            }
            FileState::Unreadable { .. } => {
                return Err(stop(
                    &file.path,
                    "it isn't a SOPS file Klavo can read; restore it with git",
                ));
            }
            FileState::UpToDate
            | FileState::UnknownRecipients { .. }
            | FileState::NeedsSync { .. } => {}
        }
        if matches!(file.format, Format::Ini | Format::Binary) {
            notes.push(format!(
                "`{shown}` is an INI or binary sops file, which `klavo run` can't turn into variables (only YAML, JSON and dotenv), so it was skipped"
            ));
            continue;
        }
        let needs_sync = matches!(file.state, FileState::NeedsSync { .. });
        let text = ctx.ws.read(&file.path)?.ok_or_else(|| {
            stop(
                &file.path,
                "it disappeared while Klavo was reading it: run the command again",
            )
        })?;
        let format = file.format;
        let sops = match &sops {
            Some(sops) => sops,
            None => ctx.sops.get()?,
        };
        let plain = match crypt::decrypt(sops, format, &text, &keys) {
            Ok(plain) => plain,
            // The file changed since it was looked at.
            Err(Refused::NonAge { unchecked_syntax }) => {
                notes.push(non_age(unchecked_syntax));
                continue;
            }
            Err(Refused::NotSops) => {
                return Err(stop(
                    &file.path,
                    "it isn't a SOPS file Klavo can read; restore it with git",
                ));
            }
            // Someone put a file in your folder that isn't encrypted for
            // you: it isn't yours yet, and stops nothing.
            Err(Refused::Sops(SopsFailure::NotARecipient)) if personal => {
                notes.push(format!(
                    "`{shown}` is in your personal folder but isn't encrypted for you yet, so it was skipped: whoever put it there needs to run `klavo sync`"
                ));
                continue;
            }
            Err(Refused::Sops(SopsFailure::NotARecipient)) => {
                return Err(Error::NeedsSyncForRun {
                    path: shown,
                    group: clean_line(group).into_owned(),
                    you,
                });
            }
            Err(Refused::Sops(failure)) => {
                return Err(crypt::decrypt_error(&file.path, failure));
            }
        };
        let doc = std::str::from_utf8(&plain)
            .ok()
            .and_then(|text| PlainDoc::parse(format, text).ok())
            .ok_or_else(|| {
                stop(
                    &file.path,
                    &format!(
                        "its decrypted content isn't {} Klavo can read: fix it with `klavo edit {shown}`",
                        crypt::format_name(format)
                    ),
                )
            })?;
        if needs_sync && personal {
            notes.push(format!(
                "`{shown}` is also encrypted for others; it was read with your key. Run `klavo sync` to encrypt it for you alone"
            ));
        } else if needs_sync {
            notes.push(format!(
                "`{shown}` isn't encrypted for everyone in {} yet; it was read with your key. Someone in {} should run `klavo sync`",
                clean_line(group),
                clean_line(group)
            ));
        }
        let (found, skipped) = values_of(&doc, &file.path)?;
        // sops prints a decrypted comment as it is, so a forged comment
        // holding a line break would add variables nobody sees in the
        // encrypted file, and so in a review.
        let shown_names = SopsFile::parse(format, &text)
            .map(|f| variable_names(&f.tree, format))
            .unwrap_or_default();
        if found.iter().any(|(name, _)| !shown_names.contains(name)) {
            return Err(stop(&file.path, HIDDEN_VARIABLES));
        }
        notes.extend(skipped);
        for (name, value) in found {
            if let Some(i) = vars.iter().position(|(n, _)| *n == name) {
                return Err(Error::NameConflict {
                    name: clean_line(&name).into_owned(),
                    files: (origin[i].clone(), shown),
                });
            }
            vars.push((name, value));
            origin.push(shown.clone());
        }
    }
    Ok(Env { vars, notes })
}

/// Where Windows would find `program` the way a shell does: the first
/// directory of `path` (`;`-separated) holding `program` with one of the
/// extensions in `pathext` (Windows's default list when unset). Only for a
/// bare name, without a directory or an extension: `std::process::Command`
/// tries `.exe` alone, so `npm`, `npx` or `code` (`.cmd` files) aren't
/// found otherwise. `None` leaves the name as it is.
pub fn windows_program(
    program: &OsStr,
    path: Option<&OsStr>,
    pathext: Option<&OsStr>,
    exists: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let name = program.to_str()?;
    if name.is_empty() || name.contains(['/', '\\']) || Path::new(name).extension().is_some() {
        return None;
    }
    let path = path?.to_str()?;
    let pathext = pathext
        .and_then(OsStr::to_str)
        .filter(|e| !e.trim().is_empty())
        .unwrap_or(".COM;.EXE;.BAT;.CMD");
    let exts: Vec<&str> = pathext
        .split(';')
        .map(str::trim)
        .filter(|e| e.starts_with('.'))
        .collect();
    for dir in path.split(';').map(|d| d.trim().trim_matches('"')) {
        if dir.is_empty() {
            continue;
        }
        for ext in &exts {
            let candidate = Path::new(dir).join(format!("{name}{ext}"));
            if exists(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// The program to start for `program`: on Windows, a bare name is looked
/// up through `PATH` and `PATHEXT`; elsewhere it is used as it is.
pub fn program_for(program: &OsStr) -> OsString {
    if cfg!(windows) {
        let found = windows_program(
            program,
            std::env::var_os("PATH").as_deref(),
            std::env::var_os("PATHEXT").as_deref(),
            &|p| p.is_file(),
        );
        if let Some(found) = found {
            return found.into_os_string();
        }
    }
    program.to_os_string()
}

/// Runs the command (no shell) with the secrets added and Klavo's own key
/// variables removed. Returns its exit code; a child ended by a signal gives
/// 128 plus the signal number.
pub fn spawn(cmd: &[OsString], env: Env) -> Result<i32, Error> {
    let Some((program, args)) = cmd.split_first() else {
        return Err(Error::NothingToDo {
            what: "there is no command to run: write it after `--`, as in `klavo run -- <command>`"
                .into(),
        });
    };
    let mut child = Command::new(program_for(program));
    child.args(args);
    for name in crate::unlock::ENV_VARS {
        child.env_remove(name);
    }
    for (name, value) in &env.vars {
        child.env(name, value.as_str());
    }
    let shown = || clean_line(&Path::new(program).to_string_lossy()).into_owned();
    let status = child
        .status()
        .map_err(|_| Error::CommandNotFound { cmd: shown() })?;
    if let Some(code) = status.code() {
        return Ok(code);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return Ok(128 + sig);
        }
    }
    Ok(1)
}
