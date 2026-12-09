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
    /// In a group's paths, encrypted by sops in a format Klavo 0.1 can't
    /// re-encrypt: sops's binary format (any extension sops doesn't know,
    /// such as `.key` or `.env.production`) or INI.
    OtherFormat,
}

impl FileState {
    pub fn needs_attention(&self) -> bool {
        matches!(
            self,
            FileState::NeedsSync { .. }
                | FileState::UnknownRecipients { .. }
                | FileState::Plaintext
                | FileState::Unreadable { .. }
                | FileState::OtherFormat
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SecretFile {
    /// `/`-separated, relative to the directory of `.sops.yaml`.
    pub path: String,
    /// `None` for a file in a format Klavo can't re-encrypt ([`FileState::OtherFormat`]).
    pub format: Option<Format>,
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
        let group = klavo.group_for(&path).map(|g| g.name.clone());
        let Some(format) = Format::from_path(Path::new(&path)) else {
            // sops stores other files whole (its binary format) or as INI;
            // only those in a group's paths are Klavo's business.
            if group.is_some() {
                if let Some(recipients) = read_text(ws, &path)?.as_deref().and_then(other_format) {
                    out.push(SecretFile {
                        path,
                        format: None,
                        group,
                        recipients,
                        state: FileState::OtherFormat,
                    });
                }
            }
            continue;
        };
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
            format: Some(format),
            group,
            recipients,
            state,
        });
    }
    Ok(out)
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
    let Some(format) = Format::from_path(Path::new(path)) else {
        return Ok(None);
    };
    let Ok(file) = SopsFile::parse(format, text) else {
        return Ok(None);
    };
    let group = klavo.group_for(path).map(|g| g.name.clone());
    classify(cfg, klavo, former, path, &group, &file).map(Some)
}

/// A file's text; `None` if it is gone or isn't text.
fn read_text(ws: &Workspace, path: &str) -> Result<Option<String>, Error> {
    match ws.read(path) {
        Ok(text) => Ok(text),
        Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// The age recipients of a sops file in a format Klavo can't re-encrypt:
/// sops's binary format (JSON with a top-level `sops` object) or INI (a
/// `[sops]` section). `None` if the text is neither.
pub fn other_format(text: &str) -> Option<Vec<String>> {
    if let Ok(file) = SopsFile::parse(Format::Json, text) {
        return Some(file.recipients());
    }
    ini_recipients(text)
}

/// The recipients listed in an INI file's `[sops]` section, where sops
/// flattens the metadata into keys such as `age__list_0__map_recipient`.
fn ini_recipients(text: &str) -> Option<Vec<String>> {
    let mut in_sops = false;
    let mut found = false;
    let mut recipients = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_sops = line[1..line.len() - 1].trim() == "sops";
            found |= in_sops;
            continue;
        }
        if !in_sops {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.starts_with("age__list_") && key.ends_with("__map_recipient") {
            recipients.push(value.trim().to_string());
        }
    }
    found.then_some(recipients)
}

/// Why a file can't be read, without anything from the file: the parser's
/// messages can quote keys and values, so only its line number is kept.
fn reason_of(format: Format, e: &klavo_sops::Error) -> String {
    let name = match format {
        Format::Yaml => "YAML",
        Format::Json => "JSON",
        Format::Dotenv => "dotenv",
        Format::Ini => "INI",
        Format::Binary => "binary",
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

    /// What sops 3.13.3 wrote for `sops encrypt --age <key> a.key`.
    const SOPS_BINARY: &str = "{\n\t\"data\": \"ENC[AES256_GCM,data:BoPYOBf1ncoAKZPi0Q==,iv:XntPr5VDTe7iVLY+m5xCwPkUX1/D+YMZFrwWKnvhBlU=,tag:JT3j1d/PDw7uYkJ9U3CCgg==,type:str]\",\n\t\"sops\": {\n\t\t\"age\": [\n\t\t\t{\n\t\t\t\t\"enc\": \"-----BEGIN AGE ENCRYPTED FILE-----\\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSAvOVAzUHRJSXhPeUc2R0NP\\nMjVCdDNEVHJSN1ZPTE1HREl6a1ZkbjJYRXd3CllKa2ZXUmlnbzd6SFovbnRpbTEv\\nL3VwOVBiMU11SEVOaWNoRHlIajZFWHMKLS0tIG9nMVg4VFRmR1RhUlM1cGREV1la\\ndDdYUUtHeWVLNHJDZHl2ZU1oMUlwbTgKZEUA3doMiUzMIqqJis9qiKfNR43FakKO\\ncFgstcPKY/gaK1zz0ArnS54/xDGWZT0KqhzKevy3FPULmHLFKcxl1A==\\n-----END AGE ENCRYPTED FILE-----\\n\",\n\t\t\t\t\"recipient\": \"age1wxca8e4xzwdcw542nvjdjq7l55zjyhrr7hp2gggedrmdemrsfcxqhsjd64\"\n\t\t\t}\n\t\t],\n\t\t\"lastmodified\": \"2026-12-09T09:32:20Z\",\n\t\t\"mac\": \"ENC[AES256_GCM,data:5fWC9zGrYIxQ1URDiez2aRAfRIatKgvdBc6tiMMnBLlKjQO6T9u+Co2H1IlUmkJNill6sDjnscxuG71QdnfbFHk5Byqn/rRl77hP0xugs5tK8lDqHlyTCab06xa+sO9dXj17Z0iUdEuWzeEkdyi0Tr8xExBwmpb40VRyryNpkW8=,iv:My2IxbUNCJtgm1gIzFa0WcD+Jyvqnc6o++aJj2SogKQ=,tag:k1sov1P/qYRhE6bs335Xcw==,type:str]\",\n\t\t\"version\": \"3.13.3\"\n\t}\n}\n";

    const RECIPIENT: &str = "age1wxca8e4xzwdcw542nvjdjq7l55zjyhrr7hp2gggedrmdemrsfcxqhsjd64";

    #[test]
    fn sops_binary_and_ini_metadata_is_found() {
        assert_eq!(other_format(SOPS_BINARY), Some(vec![RECIPIENT.to_string()]));
        let ini = format!(
            "[db]\npassword = ENC[AES256_GCM,data:eg==,iv:x,tag:y,type:str]\n\n[sops]\nage__list_0__map_enc       = -----BEGIN AGE ENCRYPTED FILE-----\\nYWdl\\n-----END AGE ENCRYPTED FILE-----\\n\nage__list_0__map_recipient = {RECIPIENT}\nlastmodified               = 2026-12-09T09:32:20Z\nversion                    = 3.13.3\n"
        );
        assert_eq!(other_format(&ini), Some(vec![RECIPIENT.to_string()]));
        for not_sops in [
            "hello\n",
            "{\"a\": 1}\n",
            "{\"sops\": 1}\n",
            "[db]\npassword = x\n",
            "-----BEGIN PRIVATE KEY-----\n",
        ] {
            assert_eq!(other_format(not_sops), None, "{not_sops}");
        }
    }

    #[test]
    fn reasons_are_cut_at_the_limit() {
        assert_eq!(cut(&"x".repeat(500)).chars().count(), REASON_LIMIT);
        assert_eq!(cut("short"), "short");
    }
}
