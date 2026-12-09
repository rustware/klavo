//! The state of every secret file in the repository: up to date, in need of
//! `klavo sync`, or something Klavo leaves alone.

use std::path::Path;

use klavo_sops::{Format, Rules, SopsFile};

use crate::Error;
use crate::config::{CreationRule, Klavo, SopsYaml};
use crate::git::Git;
use crate::term;
use crate::workspace::Workspace;

/// The longest `Unreadable` reason, in characters.
const REASON_LIMIT: usize = 200;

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
    /// Also encrypted for KMS, PGP or other non-age keys.
    NonAge,
    /// The first rule that matches isn't one Klavo generates.
    NotManaged,
    /// Encrypted, but no rule matches it.
    NoGroup,
}

impl FileState {
    pub fn needs_attention(&self) -> bool {
        matches!(
            self,
            FileState::NeedsSync { .. }
                | FileState::UnknownRecipients { .. }
                | FileState::Plaintext
                | FileState::Unreadable { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SecretFile {
    /// `/`-separated, relative to the directory of `.sops.yaml`.
    pub path: String,
    pub format: Format,
    pub group: Option<String>,
    /// The age recipients the file is encrypted for (empty if unreadable).
    pub recipients: Vec<String>,
    pub state: FileState,
}

impl SecretFile {
    /// Whether the file needs `klavo sync` or a person's attention.
    /// A file in a group that also uses KMS or PGP keys counts: Klavo
    /// can't keep its recipients in line with the group.
    pub fn needs_attention(&self) -> bool {
        self.state.needs_attention() || (self.state == FileState::NonAge && self.group.is_some())
    }
}

/// Classifies every file git lists that is, or in a group should be, a sops file.
pub fn scan(ws: &Workspace, cfg: &SopsYaml) -> Result<Vec<SecretFile>, Error> {
    let klavo = cfg.klavo().ok_or(Error::NoKlavoSection)?;
    let former: Vec<String> = Git::new(ws)
        .former_members()?
        .into_iter()
        .map(|f| f.age)
        .collect();
    let mut out = Vec::new();
    for path in ws.files()? {
        let Some(format) = Format::from_path(Path::new(&path)) else {
            continue;
        };
        let group = klavo.group_for(&path).map(|g| g.name.clone());
        let parsed = match ws.read(&path) {
            Ok(Some(text)) => SopsFile::parse(format, &text),
            Ok(None) => continue,
            // Not text: it can't be a sops file.
            Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData => {
                Err(klavo_sops::Error::Unsupported("not text".into()))
            }
            Err(e) => return Err(e),
        };
        let (recipients, state) = match parsed {
            Ok(file) => (
                file.recipients(),
                classify(cfg, klavo, &former, &path, &group, &file)?,
            ),
            // Outside every group, plain and broken files are not Klavo's business.
            Err(_) if group.is_none() => continue,
            Err(klavo_sops::Error::NoMetadata) => (Vec::new(), FileState::Plaintext),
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
            recipients,
            state,
        });
    }
    Ok(out)
}

/// Why a file can't be read, without anything from the file: the parser's
/// messages can quote keys and values, so only its line number is kept.
fn reason_of(format: Format, e: &klavo_sops::Error) -> String {
    let name = match format {
        Format::Yaml => "YAML",
        Format::Json => "JSON",
        Format::Dotenv => "dotenv",
    };
    let text = match e {
        klavo_sops::Error::Parse { line, .. } => format!("line {line}: not valid {name}"),
        _ => format!("not a {name} file Klavo can read"),
    };
    cut(&text)
}

fn cut(text: &str) -> String {
    term::clean(text).chars().take(REASON_LIMIT).collect()
}

/// `former`: age keys listed in an earlier committed `.sops.yaml`; a file
/// still encrypted for them needs a sync, but they aren't unknown.
fn classify(
    cfg: &SopsYaml,
    klavo: &Klavo,
    former: &[String],
    path: &str,
    group: &Option<String>,
    file: &SopsFile,
) -> Result<FileState, Error> {
    if !file.metadata.age_only() {
        return Ok(FileState::NonAge);
    }
    let rule = cfg.rule_for(path)?;
    let (Some(group), Some(rule)) = (group, rule) else {
        return Ok(match rule {
            Some(r) if r.group.is_none() => FileState::NotManaged,
            _ => FileState::NoGroup,
        });
    };
    if rule.group.as_ref() != Some(group) {
        return Ok(FileState::NotManaged);
    }

    let have = file.recipients();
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
    let want = klavo.recipients(group);
    let same_recipients =
        have.iter().all(|k| want.contains(k)) && want.iter().all(|k| have.contains(k));
    let rules_differ = file.metadata.rules != effective_rules(rule);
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
    fn reasons_are_cut_at_the_limit() {
        assert_eq!(cut(&"x".repeat(500)).chars().count(), REASON_LIMIT);
        assert_eq!(cut("short"), "short");
    }
}
