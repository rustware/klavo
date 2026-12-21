//! The state of every secret file in the repository: up to date, in need of
//! `klavo sync`, or something Klavo leaves alone.

use std::collections::HashMap;
use std::hash::Hash;
use std::path::Path;

use crate::Error;
use crate::config::{CreationRule, Klavo, Readers, SopsYaml};
use crate::git::Git;
use crate::sops::format::{Error as FormatError, Format, Metadata, Rules};
use crate::term;
use crate::workspace::{FileId, Workspace};

/// The longest `Unreadable` reason, in characters.
const REASON_LIMIT: usize = 200;

/// Why a file in a group that is a symbolic link, or inside a linked
/// directory, is refused.
pub const LINKED: &str = "it is a symbolic link, or inside a linked directory, and Klavo doesn't follow links: put the file itself there";

/// The rules a creation rule gives a new file: its own selectors, or, with
/// none, sops's default (`unencrypted_suffix: _unencrypted`).
pub fn effective_rules(rule: &CreationRule) -> Rules {
    let r = &rule.rules;
    let none = r.unencrypted_suffix.is_none()
        && r.encrypted_suffix.is_none()
        && r.unencrypted_regex.is_none()
        && r.encrypted_regex.is_none()
        && r.unencrypted_comment_regex.is_none()
        && r.encrypted_comment_regex.is_none();
    if none {
        Rules {
            mac_only_encrypted: r.mac_only_encrypted,
            ..Rules::sops_default()
        }
    } else {
        r.clone()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileState {
    /// Encrypted for exactly the group's members, with the group's rules.
    UpToDate,
    /// The recipients or the rules differ from the group's.
    NeedsSync { rules_differ: bool },
    /// Encrypted for keys that no person or machine has.
    UnknownRecipients { keys: Vec<String> },
    /// In a group's paths, but not encrypted.
    Plaintext,
    /// In a group's paths, but it doesn't parse.
    Unreadable { reason: String },
    /// Not age-only: also encrypted for KMS, PGP or other non-age keys, or,
    /// with `unchecked_syntax`, an INI file whose key list Klavo can't check.
    NonAge { unchecked_syntax: bool },
    /// The first rule that matches isn't one Klavo generates.
    NotManaged,
    /// Encrypted, but no rule matches it.
    NoGroup,
    /// In a group's paths, but Klavo won't touch it: it is a symbolic link,
    /// or the same file on disk as another path. `reason` is already
    /// cleaned for the terminal.
    Refused { reason: String },
}

impl FileState {
    pub fn needs_attention(&self) -> bool {
        matches!(
            self,
            FileState::NeedsSync { .. }
                | FileState::UnknownRecipients { .. }
                | FileState::Plaintext
                | FileState::Unreadable { .. }
                | FileState::Refused { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SecretFile {
    /// `/`-separated, relative to the directory of `.sops.yaml`.
    pub path: String,
    /// The format sops picks for the file's name.
    pub format: Format,
    /// The file's group; `None` for a personal file and outside Klavo.
    pub group: Option<String>,
    /// For a file in a personal folder: the person or machine it belongs
    /// to, the only one it is encrypted for.
    pub owner: Option<String>,
    /// The age recipients the file is encrypted for (empty if unreadable).
    pub recipients: Vec<String>,
    pub state: FileState,
}

impl SecretFile {
    /// Whether the file is Klavo's: in a group, or in a personal folder.
    pub fn managed(&self) -> bool {
        self.group.is_some() || self.owner.is_some()
    }

    /// The file's group, or `<owner> (personal)`, for lists that name
    /// groups. `None` outside Klavo.
    pub fn label(&self) -> Option<String> {
        match (&self.group, &self.owner) {
            (Some(g), _) => Some(g.clone()),
            (None, Some(o)) => Some(crate::config::personal_label(o)),
            (None, None) => None,
        }
    }

    /// Whether the file needs `klavo sync` or a person's attention.
    /// A file in a group that also uses KMS or PGP keys counts: Klavo
    /// can't keep its recipients in line with the group.
    pub fn needs_attention(&self) -> bool {
        self.state.needs_attention()
            || (matches!(self.state, FileState::NonAge { .. }) && self.managed())
    }
}

/// Why a file that isn't age-only is left alone, to follow its name.
pub fn non_age_reason(unchecked_syntax: bool) -> &'static str {
    if unchecked_syntax {
        "uses INI syntax Klavo can't check (a multi-line value, a quoted key, or a line ending in \\)"
    } else {
        "is also encrypted for keys that aren't age keys (KMS, PGP)"
    }
}

/// Classifies every file git lists that is, or in a group should be, a sops
/// file. A file in a group that is a symbolic link, or the same file on disk
/// as another path of a group, is [`FileState::Refused`]; a link outside
/// every group isn't listed.
pub fn scan(ws: &Workspace, cfg: &SopsYaml) -> Result<Vec<SecretFile>, Error> {
    let klavo = cfg.klavo().ok_or(Error::NoKlavoSection)?;
    let former: Vec<String> = Git::new(ws)
        .former_members()?
        .into_iter()
        .map(|f| f.age)
        .collect();
    let mut out = Vec::new();
    for path in ws.files()? {
        let readers = klavo.readers(&path);
        let group = readers.as_ref().and_then(|r| r.group.clone());
        let owner = readers.as_ref().and_then(|r| r.owner.clone());
        let managed = readers.is_some();
        let format = Format::from_path(Path::new(&path));
        if ws.through_link(&path)? {
            if managed {
                out.push(SecretFile {
                    path,
                    format,
                    group,
                    owner,
                    recipients: Vec::new(),
                    state: FileState::Refused {
                        reason: LINKED.to_string(),
                    },
                });
            }
            continue;
        }
        let text = if matches!(format, Format::Ini | Format::Binary) {
            // Any file can be INI or binary to sops, so most of them are not
            // sops files: look at the size and the first bytes before reading.
            match ws.read_candidate(&path, format == Format::Binary)? {
                Some(text) => text,
                None => continue,
            }
        } else {
            match ws.read(&path) {
                Ok(Some(text)) => text,
                Ok(None) => continue,
                // Not text: it can't be a sops file.
                Err(Error::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::InvalidData =>
                {
                    let reason = reason_of(format, &FormatError::Unsupported("not text".into()));
                    if !managed {
                        continue;
                    }
                    out.push(SecretFile {
                        path,
                        format,
                        group,
                        owner,
                        recipients: Vec::new(),
                        state: FileState::Unreadable { reason },
                    });
                    continue;
                }
                Err(e) => return Err(e),
            }
        };
        let (recipients, state) = match Metadata::read(format, &text) {
            Ok(meta) => (
                recipients_of(&meta),
                classify(cfg, klavo, &former, &path, format, readers.as_ref(), &meta)?,
            ),
            // Outside Klavo's paths, plain and broken files are not its business.
            Err(_) if !managed => continue,
            // Any file can be INI or binary to sops, such as a README next to
            // the secrets: without sops metadata it isn't a secret file.
            Err(_) if matches!(format, Format::Ini | Format::Binary) => continue,
            Err(FormatError::NoMetadata) => (Vec::new(), FileState::Plaintext),
            Err(e) => (
                Vec::new(),
                FileState::Unreadable {
                    reason: reason_of(format, &e),
                },
            ),
        };
        out.push(SecretFile {
            path,
            format,
            group,
            owner,
            recipients,
            state,
        });
    }
    refuse_aliases(ws, &mut out)?;
    Ok(out)
}

/// Refuses every file of a group that is the same file on disk as another:
/// a hard link, or another spelling of its path where case doesn't count.
fn refuse_aliases(ws: &Workspace, files: &mut [SecretFile]) -> Result<(), Error> {
    let mut ids = Vec::new();
    for (i, f) in files.iter().enumerate() {
        if !f.managed() || matches!(f.state, FileState::Refused { .. }) {
            continue;
        }
        if let Some(id) = ws.file_id(&f.path)? {
            ids.push((i, id));
        }
    }
    let keys: Vec<FileId> = ids.iter().map(|(_, id)| *id).collect();
    for (k, other) in first_other(&keys).into_iter().enumerate() {
        let Some(other) = other else { continue };
        let reason = same_file_reason(&files[ids[other].0].path);
        files[ids[k].0].state = FileState::Refused { reason };
    }
    Ok(())
}

fn same_file_reason(other: &str) -> String {
    format!(
        "it is the same file on disk as `{}` (another spelling of its path, or a hard link): keep it under one path only",
        term::clean_line(other)
    )
}

/// For each item, the index of the first other item equal to it.
fn first_other<T: Eq + Hash>(items: &[T]) -> Vec<Option<usize>> {
    let mut at: HashMap<&T, Vec<usize>> = HashMap::new();
    for (i, item) in items.iter().enumerate() {
        at.entry(item).or_default().push(i);
    }
    items
        .iter()
        .enumerate()
        .map(|(i, item)| at[item].iter().copied().find(|&j| j != i))
        .collect()
}

/// The state a version of the file at `path` (its `text`, for example as
/// committed) has under `cfg`, judged as [`scan`] judges the file itself.
/// `None` when the text isn't a sops file Klavo can read. `former`: age
/// keys listed in an earlier committed `.sops.yaml`.
pub(crate) fn state_of_text(
    cfg: &SopsYaml,
    former: &[String],
    path: &str,
    text: &str,
) -> Result<Option<FileState>, Error> {
    let klavo = cfg.klavo().ok_or(Error::NoKlavoSection)?;
    let format = Format::from_path(Path::new(path));
    let Ok(meta) = Metadata::read(format, text) else {
        return Ok(None);
    };
    let readers = klavo.readers(path);
    classify(cfg, klavo, former, path, format, readers.as_ref(), &meta).map(Some)
}

/// The age recipients a file is encrypted for, in file order.
fn recipients_of(meta: &Metadata) -> Vec<String> {
    meta.age.iter().map(|s| s.recipient.clone()).collect()
}

/// Why a file can't be read, without anything from the file: the parser's
/// messages can quote keys and values, so only its line number is kept.
fn reason_of(format: Format, e: &FormatError) -> String {
    let name = match format {
        Format::Yaml => "YAML",
        Format::Json => "JSON",
        Format::Dotenv => "dotenv",
        Format::Ini => "INI",
        Format::Binary => "binary",
    };
    let text = match e {
        FormatError::Parse { line, .. } => format!("line {line}: not valid {name}"),
        _ => format!("not a {name} file Klavo can read"),
    };
    cut(&text)
}

fn cut(text: &str) -> String {
    term::clean(text).chars().take(REASON_LIMIT).collect()
}

/// Whether `rule` is the one Klavo generates for these readers: their
/// group's, or the owner's personal rule.
pub fn rule_is_theirs(rule: &CreationRule, readers: &Readers) -> bool {
    rule.group == readers.group && rule.owner == readers.owner
}

/// `former`: age keys listed in an earlier committed `.sops.yaml`; a file
/// still encrypted for them needs a sync, but they aren't unknown.
fn classify(
    cfg: &SopsYaml,
    klavo: &Klavo,
    former: &[String],
    path: &str,
    format: Format,
    readers: Option<&Readers>,
    meta: &Metadata,
) -> Result<FileState, Error> {
    if !meta.age_only() {
        return Ok(FileState::NonAge {
            unchecked_syntax: meta.unchecked_syntax_only(),
        });
    }
    let rule = cfg.rule_for(path)?;
    let (Some(readers), Some(rule)) = (readers, rule) else {
        return Ok(match rule {
            Some(r) if !r.managed() => FileState::NotManaged,
            _ => FileState::NoGroup,
        });
    };
    if !rule_is_theirs(rule, readers) {
        return Ok(FileState::NotManaged);
    }

    let have = recipients_of(meta);
    let known: Vec<&str> = klavo
        .people
        .iter()
        .map(|p| p.age.as_str())
        .chain(klavo.machines.iter().map(|m| m.age.as_str()))
        .collect();
    let unknown: Vec<String> = have
        .iter()
        .filter(|k| !known.contains(&k.as_str()) && !former.contains(k))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        return Ok(FileState::UnknownRecipients { keys: unknown });
    }
    let want = klavo.recipients_for(path);
    let same_recipients =
        have.iter().all(|k| want.contains(k)) && want.iter().all(|k| have.contains(k));
    // sops keeps no rules in a file it stores whole, so there is nothing to compare.
    let rules_differ = format != Format::Binary && meta.rules != effective_rules(rule);
    Ok(if same_recipients && !rules_differ {
        FileState::UpToDate
    } else {
        FileState::NeedsSync { rules_differ }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_other_finds_the_first_equal_item() {
        assert_eq!(
            first_other(&[1, 2, 1, 3, 1]),
            [Some(2), None, Some(0), None, Some(0)]
        );
        assert_eq!(first_other::<u8>(&[]), []);
    }

    #[test]
    fn reasons_are_cut_at_the_limit() {
        assert_eq!(cut(&"x".repeat(500)).chars().count(), REASON_LIMIT);
        assert_eq!(cut("short"), "short");
    }
}
