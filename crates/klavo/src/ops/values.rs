//! `set` and `edit`: change one value, or a whole file, and encrypt it again
//! for its group with a new data key.
//!
//! Both only touch files that are in sync with their group: encrypted for
//! exactly its members, with its rules. A file's own `sops:` metadata is
//! untrusted, so what a file claims is never used to decide how to write it.
//! `sops` does the decrypting and encrypting.

use zeroize::Zeroizing;

use super::Ctx;
use super::crypt::{self, Plain, Refused};
use super::sync::require_proofs;
use crate::Error;
use crate::config::Person;
use crate::files::{self, FileState, effective_rules};
use crate::sops::AgeKeys;
use crate::sops::format::{
    Entry, Error as FormatError, Format, Node, PlainDoc, Rules, Scalar, SopsFile,
};
use crate::term::clean_line;

/// A file opened for editing.
pub struct Editing {
    pub path: String,
    pub format: Format,
    /// The decrypted text; empty for a file that doesn't exist yet.
    pub plain: Zeroizing<String>,
    pub is_new: bool,
    /// The file's text when it was opened (ciphertext); `None` for a new file.
    /// `save` refuses if the file is no longer exactly this.
    pub original: Option<String>,
}

impl Target {
    /// Who reads the file, when it is created.
    fn new_file(&self) -> Option<NewFile> {
        self.existing.is_none().then(|| NewFile {
            group: self.group.clone(),
            members: self.members.clone(),
        })
    }

    /// The group, or `<owner> (personal)`.
    fn label(&self) -> String {
        match (&self.group, &self.owner) {
            (Some(g), _) => g.clone(),
            (None, Some(o)) => crate::config::personal_label(o),
            (None, None) => String::new(),
        }
    }
}

impl std::fmt::Debug for Editing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Editing")
            .field("path", &self.path)
            .field("is_new", &self.is_new)
            .finish_non_exhaustive()
    }
}

/// A file that didn't exist before, and who can read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewFile {
    /// Its group; `None` for a file in a personal folder.
    pub group: Option<String>,
    /// The group's member names, in member order; for a personal file,
    /// its owner alone.
    pub members: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveOutcome {
    /// The text didn't change: nothing was written.
    Unchanged,
    Saved {
        /// The keys added or changed that the group's rules store in plain text.
        plain: Vec<String>,
        /// See [`kubernetes_hint`].
        kubernetes_hint: Option<String>,
    },
    /// The file didn't exist: it was created.
    Created {
        file: NewFile,
        /// As for `Saved`.
        plain: Vec<String>,
        kubernetes_hint: Option<String>,
    },
}

/// What a file's group asks of a write.
struct Target {
    path: String,
    format: Format,
    /// Its group; `None` for a personal file.
    group: Option<String>,
    /// For a personal file: whose it is.
    owner: Option<String>,
    /// Who reads it: the group's members, or a personal file's owner.
    members: Vec<String>,
    rules: Rules,
    recipients: Vec<String>,
    people: Vec<Person>,
    /// The file's text as it is now; `None` if it doesn't exist yet.
    existing: Option<String>,
}

/// The command a file is checked for: they support different formats.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Set,
    Edit,
}

fn cant_use(path: &str, reason: &str) -> Error {
    Error::CantUse {
        path: clean_line(path).into_owned(),
        reason: reason.to_string(),
    }
}

/// Every path component must be a plain name: no `.`, `..`, or empty part.
fn plain_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains('\\')
        && path.split('/').all(|c| !matches!(c, "" | "." | ".."))
}

/// Checks that Klavo may write `path` with `command`, and finds what to
/// write it with. Nothing here runs `sops`.
fn guard(ctx: &Ctx, path: &str, command: Command) -> Result<Target, Error> {
    let shown = || clean_line(path).into_owned();
    if !plain_path(path) {
        return Err(Error::NotKlavos { path: shown() });
    }
    let format = Format::from_path(std::path::Path::new(path));
    match (format, command) {
        (Format::Yaml | Format::Json | Format::Dotenv, _) | (Format::Ini, Command::Edit) => {}
        (Format::Ini, Command::Set) => {
            return Err(cant_use(
                path,
                &format!(
                    "`klavo set` changes only YAML, JSON and dotenv files: change an INI file with `klavo edit {}`",
                    shown()
                ),
            ));
        }
        // An existing binary sops file: sops stores it whole.
        (Format::Binary, Command::Edit) if !matches!(ctx.ws.read(path), Ok(None)) => {
            return Err(cant_use(
                path,
                &format!(
                    "binary sops files can't be edited as text: edit it with `sops edit {}` and an age key file, or move its content into a YAML, JSON or dotenv file",
                    shown()
                ),
            ));
        }
        (Format::Binary, _) => return Err(Error::UnsupportedFormat { path: shown() }),
    }
    let cfg = ctx.ws.load()?.ok_or(Error::NoSopsYaml)?;
    let klavo = cfg.klavo().cloned().ok_or(Error::NoKlavoSection)?;
    let not_klavos = || Error::NotKlavos { path: shown() };

    // A personal folder for a name nobody has: say so, rather than that
    // the path isn't Klavo's.
    if let Some(name) = klavo.unowned(path) {
        return Err(Error::NoSuchOwner {
            path: shown(),
            name: clean_line(&name).into_owned(),
        });
    }
    let readers = klavo.readers(path).ok_or_else(not_klavos)?;
    if ctx.ws.read(path)?.is_some() {
        let found = files::scan(ctx.ws, &cfg)?
            .into_iter()
            .find(|f| f.path == path);
        let Some(found) = found else {
            return Err(not_klavos());
        };
        match found.state {
            FileState::UpToDate => {}
            FileState::Plaintext => {
                return Err(Error::PlaintextInGroup { path: shown() });
            }
            FileState::NeedsSync { .. } | FileState::UnknownRecipients { .. } => {
                return Err(match &readers.owner {
                    Some(owner) => Error::NotInSyncPersonal {
                        path: shown(),
                        owner: clean_line(owner).into_owned(),
                    },
                    None => Error::NotInSync {
                        path: shown(),
                        group: clean_line(&readers.label()).into_owned(),
                    },
                });
            }
            FileState::Unreadable { .. } => {
                return Err(cant_use(
                    path,
                    "it isn't a file Klavo can read: restore it with git",
                ));
            }
            FileState::Refused { reason } => return Err(cant_use(path, &reason)),
            FileState::NonAge { .. } | FileState::NotManaged | FileState::NoGroup => {
                return Err(not_klavos());
            }
        }
    }
    // The rule Klavo generates for the file's readers must be the first
    // one sops would pick.
    let rule = cfg
        .rule_for(path)?
        .filter(|r| files::rule_is_theirs(r, &readers))
        .ok_or_else(not_klavos)?;
    // The file's readers are the recipients: none may have an age key that
    // their SSH key doesn't vouch for. For a personal file, that is its
    // owner alone.
    require_proofs(klavo.unproven_for(path))?;
    Ok(Target {
        path: path.to_string(),
        format,
        rules: effective_rules(rule),
        members: readers.members,
        recipients: klavo.recipients_for(path),
        people: klavo.people,
        existing: ctx.ws.read(path)?,
        group: readers.group,
        owner: readers.owner,
    })
}

fn empty_doc(format: Format) -> PlainDoc {
    let src = match format {
        Format::Yaml | Format::Json => "{}",
        Format::Dotenv | Format::Ini | Format::Binary => "",
    };
    PlainDoc::parse(format, src).expect("an empty document parses")
}

/// The file's current text, decrypted by `sops` with your keys; empty for a
/// file that doesn't exist yet.
fn decrypt_existing(ctx: &mut Ctx, t: &Target) -> Result<Zeroizing<String>, Error> {
    let Some(text) = &t.existing else {
        return Ok(Zeroizing::new(String::new()));
    };
    // `sops` may have to be downloaded: that comes before any approval.
    let sops = ctx.sops.get()?.clone();
    let ids = ctx
        .unlock
        .identities(&t.people, ctx.key, &mut *ctx.prompt)?;
    let keys = AgeKeys::from_identities(&ids);
    let plain = crypt::decrypt(&sops, t.format, text, &keys).map_err(|refused| match refused {
        // The guard refuses these with the same checks, so the file
        // changed since it was looked at.
        Refused::NonAge { .. } => Error::NotKlavos {
            path: clean_line(&t.path).into_owned(),
        },
        Refused::NotSops => cant_use(
            &t.path,
            "it isn't a SOPS file Klavo can read; restore it with git",
        ),
        // The file is encrypted for exactly its group: a key that isn't
        // one of its recipients isn't in the group.
        Refused::Sops(failure) => crypt::decrypt_error(&t.path, failure),
    })?;
    match std::str::from_utf8(&plain) {
        Ok(text) => Ok(Zeroizing::new(text.to_owned())),
        Err(_) => Err(cant_use(
            &t.path,
            "sops decrypted it to something that isn't text: restore it with git",
        )),
    }
}

/// The file's current content as a document.
fn decrypt_doc(ctx: &mut Ctx, t: &Target) -> Result<PlainDoc, Error> {
    if t.existing.is_none() {
        return Ok(empty_doc(t.format));
    }
    let plain = decrypt_existing(ctx, t)?;
    PlainDoc::parse(t.format, &plain).map_err(|_| {
        cant_use(
            &t.path,
            &format!(
                "its decrypted content isn't {} Klavo can read: fix it with `klavo edit {}`",
                crypt::format_name(t.format),
                clean_line(&t.path)
            ),
        )
    })
}

/// Encrypts with a new data key for the group, and checks what `sops` made.
fn encrypt(ctx: &mut Ctx, t: &Target, plain: &str, source: Plain) -> Result<String, Error> {
    let sops = ctx.sops.get()?.clone();
    crypt::encrypt(
        &sops,
        &t.path,
        t.format,
        plain.as_bytes(),
        source,
        &t.recipients,
        &t.rules,
    )
}

/// What [`set`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetOutcome {
    /// Who can read the file, when this created it.
    pub created: Option<NewFile>,
    /// The keys other than this one that the group's rules store in plain
    /// text.
    pub plain: Vec<String>,
    /// See [`kubernetes_hint`].
    pub kubernetes_hint: Option<String>,
}

/// Sets one top-level value (in a Kubernetes Secret: under `stringData`).
/// An existing key keeps its place and comments; a new one goes last.
pub fn set(
    ctx: &mut Ctx,
    path: &str,
    name: &str,
    value: Zeroizing<String>,
) -> Result<SetOutcome, Error> {
    let t = guard(ctx, path, Command::Set)?;
    if !valid_name(t.format, name) {
        return Err(cant_use(
            path,
            "that name can't be used as a key in this file: pick another name",
        ));
    }
    let mut doc = decrypt_doc(ctx, &t)?;
    let before = Zeroizing::new(doc.to_string());
    let hint = kubernetes_hint(&t, &doc.tree);
    let Node::Map(top) = &mut doc.tree else {
        return Err(cant_use(
            path,
            "its top level isn't a set of keys and values: fix it with `klavo edit`",
        ));
    };
    let k8s = t.format != Format::Dotenv && is_k8s_secret_map(top);
    let entries = if k8s {
        string_data(top).ok_or_else(|| {
            cant_use(
                path,
                "its `stringData` isn't a set of keys: fix it with `klavo edit`",
            )
        })?
    } else {
        top
    };
    if t.rules.is_kubernetes() && !k8s {
        return Err(cant_use(
            path,
            &format!(
                "{} encrypts only `data` and `stringData` of Kubernetes Secrets, and this file isn't one (`kind: Secret`): write the Secret with `klavo edit {}`",
                clean_line(&t.label()),
                clean_line(path)
            ),
        ));
    }
    let node = Node::Scalar(Scalar::Str(value.to_string()));
    match entries
        .iter_mut()
        .find_map(|e| matches!(e, Entry::Pair(k, _) if k == name).then_some(e))
    {
        Some(Entry::Pair(_, existing)) => *existing = node,
        _ => entries.push(Entry::Pair(name.to_string(), node)),
    }
    let plain = Zeroizing::new(doc.to_string());
    drop(doc);
    let text = encrypt(ctx, &t, &plain, Plain::Built)?;
    // Whether the rules encrypt this value depends on the comments around
    // it, so ask the encryption itself. Empty values are never encrypted.
    let file = SopsFile::parse(t.format, &text).map_err(|_| Error::SopsOutput {
        path: clean_line(path).into_owned(),
        reason: "can't be read back".into(),
    })?;
    if !value.is_empty() && !stored_encrypted(&file.tree, k8s, name) {
        return Err(cant_use(
            path,
            "the group's rules would leave that key unencrypted: use a name they encrypt",
        ));
    }
    ctx.ws.write(&t.path, &text)?;
    let plain_keys = crypt::plain_keys(t.format, &before, &plain, &text);
    Ok(SetOutcome {
        created: t.new_file(),
        plain: plain_keys,
        kubernetes_hint: hint,
    })
}

/// The group's name when the document is a Kubernetes Secret and the
/// group's rules are sops's default, which encrypts `kind` and `metadata`
/// too: Flux and KSOPS can't read such a Secret, so `klavo group edit
/// <group> --kubernetes` is worth suggesting.
fn kubernetes_hint(t: &Target, tree: &Node) -> Option<String> {
    let default = t.rules.with_selectors(&Rules::sops_default()) == t.rules;
    let group = t.group.clone()?;
    (t.format != Format::Dotenv && default && is_k8s_secret(tree)).then_some(group)
}

/// Whether the top-level `name` (under `stringData` for a Kubernetes
/// Secret) holds an encrypted value.
fn stored_encrypted(tree: &Node, k8s: bool, name: &str) -> bool {
    fn find<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
        let Node::Map(entries) = node else {
            return None;
        };
        entries.iter().find_map(|e| match e {
            Entry::Pair(k, v) if k == key => Some(v),
            _ => None,
        })
    }
    let holder = if k8s {
        find(tree, "stringData")
    } else {
        Some(tree)
    };
    matches!(
        holder.and_then(|h| find(h, name)),
        Some(Node::Scalar(Scalar::Str(v))) if v.starts_with("ENC[")
    )
}

fn valid_name(format: Format, name: &str) -> bool {
    if name.is_empty() || name.chars().any(char::is_control) {
        return false;
    }
    match format {
        // `sops_*` lines hold the metadata.
        Format::Dotenv => !name.contains(['=', ' ', '\t', '#']) && !name.starts_with("sops_"),
        Format::Yaml | Format::Json => name != "sops",
        Format::Ini | Format::Binary => false,
    }
}

fn is_k8s_secret_map(top: &[Entry]) -> bool {
    top.iter().any(|e| {
        matches!(e, Entry::Pair(k, Node::Scalar(Scalar::Str(v))) if k == "kind" && v == "Secret")
    })
}

/// Whether a document is a Kubernetes Secret: `kind: Secret` at its top.
pub(crate) fn is_k8s_secret(tree: &Node) -> bool {
    matches!(tree, Node::Map(top) if is_k8s_secret_map(top))
}

/// The entries of `stringData`, created when missing.
fn string_data(top: &mut Vec<Entry>) -> Option<&mut Vec<Entry>> {
    let at = match top
        .iter()
        .position(|e| matches!(e, Entry::Pair(k, _) if k == "stringData"))
    {
        Some(i) => i,
        None => {
            top.push(Entry::Pair("stringData".into(), Node::Map(Vec::new())));
            top.len() - 1
        }
    };
    let Entry::Pair(_, node) = &mut top[at] else {
        return None;
    };
    // `stringData:` with nothing under it.
    if matches!(node, Node::Scalar(Scalar::Null)) {
        *node = Node::Map(Vec::new());
    }
    match node {
        Node::Map(entries) => Some(entries),
        _ => None,
    }
}

/// Opens a file for editing: its decrypted text, or nothing for a new file.
pub fn open(ctx: &mut Ctx, path: &str) -> Result<Editing, Error> {
    let t = guard(ctx, path, Command::Edit)?;
    // `sops` is found (or downloaded) now, so that can't fail after
    // someone typed secrets into the editor.
    ctx.sops.get()?;
    let plain = decrypt_existing(ctx, &t)?;
    Ok(Editing {
        is_new: t.existing.is_none(),
        path: t.path,
        format: t.format,
        plain,
        original: t.existing,
    })
}

/// Encrypts the edited text for the file's group and writes it. A new data
/// key every time; text equal to what `open` gave writes nothing.
pub fn save(ctx: &mut Ctx, editing: &Editing, text: &str) -> Result<SaveOutcome, Error> {
    if text == editing.plain.as_str() || (editing.is_new && text.trim().is_empty()) {
        return Ok(SaveOutcome::Unchanged);
    }
    // sops reads INI itself; the other formats are checked here first, so
    // a mistake is reported by line.
    let plain = match editing.format {
        Format::Ini => Zeroizing::new(text.to_string()),
        format => Zeroizing::new(parse_edited(format, text)?.to_string()),
    };
    let t = guard(ctx, &editing.path, Command::Edit)?;
    if t.existing != editing.original {
        return Err(cant_use(
            &t.path,
            "it changed while you were editing: run `klavo edit` again",
        ));
    }
    let encrypted = encrypt(ctx, &t, &plain, Plain::Edited)?;
    // Rules that leave every value in plain text would publish what was
    // typed as secrets.
    if crypt::encrypts_nothing(&t.path, t.format, &plain, &encrypted)? {
        return Err(Error::RulesEncryptNothing {
            path: clean_line(&t.path).into_owned(),
            group: clean_line(&t.label()).into_owned(),
        });
    }
    ctx.ws.write(&t.path, &encrypted)?;
    let kubernetes_hint = match editing.format {
        Format::Ini => None,
        format => PlainDoc::parse(format, &plain)
            .ok()
            .and_then(|doc| kubernetes_hint(&t, &doc.tree)),
    };
    let plain = crypt::plain_keys(t.format, &editing.plain, &plain, &encrypted);
    Ok(match t.new_file() {
        Some(file) => SaveOutcome::Created {
            file,
            plain,
            kubernetes_hint,
        },
        None => SaveOutcome::Saved {
            plain,
            kubernetes_hint,
        },
    })
}

/// The edited text as a document. The reasons say where, never what.
fn parse_edited(format: Format, text: &str) -> Result<PlainDoc, Error> {
    let invalid = |reason: String| Error::EditedFileInvalid { reason };
    if text.trim().is_empty() {
        return Ok(empty_doc(format));
    }
    let name = match format {
        Format::Yaml => "YAML",
        Format::Json => "JSON",
        Format::Dotenv => "dotenv",
        Format::Ini => "INI",
        Format::Binary => "binary",
    };
    let doc = PlainDoc::parse(format, text).map_err(|e| match e {
        FormatError::Parse { line, .. } => invalid(format!("line {line} isn't valid {name}")),
        FormatError::Unsupported(_) => {
            invalid("the text contains a `sops` section: remove it, Klavo adds its own".to_string())
        }
        _ => invalid(format!("it isn't valid {name}")),
    })?;
    if !matches!(doc.tree, Node::Map(_)) {
        return Err(invalid(
            "the top level must be keys with values".to_string(),
        ));
    }
    Ok(doc)
}
