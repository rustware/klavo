//! Decrypting and encrypting repository files with `sops`, and the checks
//! around both.
//!
//! `sops` acts on every key a file's own metadata lists, KMS and PGP
//! included, so only files whose keys are all age keys are decrypted. What
//! `sops` encrypts is never trusted blindly: its recipients and rules must be
//! exactly the ones asked for before anything is written.

use std::collections::BTreeSet;
use std::io::Write;

use klavo_sops::{Format, Metadata, Node, Rules};
use zeroize::Zeroizing;

use crate::Error;
use crate::sops::{AgeKeys, Sops, SopsFailure, type_name};
use crate::term::clean_line;

/// Why a file wasn't decrypted.
pub(super) enum Refused {
    /// Its metadata lists keys that aren't age keys, which `sops` would try.
    NonAge,
    /// It has no sops metadata Klavo can read.
    NotSops,
    Sops(SopsFailure),
}

/// The name of a format in messages.
pub(super) fn format_name(format: Format) -> &'static str {
    match format {
        Format::Yaml => "YAML",
        Format::Json => "JSON",
        Format::Dotenv => "dotenv",
        Format::Ini => "INI",
        Format::Binary => "binary",
    }
}

/// Whether every key that holds the data key is an age key. Sections Klavo
/// doesn't know that hold anything count as other keys.
pub(super) fn only_age_keys(meta: &Metadata) -> bool {
    let holds_something = |node: &Node| match node {
        Node::Map(entries) | Node::List(entries) => !entries.is_empty(),
        Node::Scalar(_) => false,
    };
    meta.age_only() && !meta.extra.iter().any(|(_, value)| holds_something(value))
}

/// `text`, the content of a sops file, decrypted. These exact bytes are
/// checked and then handed to `sops` through a private copy, so the file
/// can't change in between.
pub(super) fn decrypt(
    sops: &Sops,
    format: Format,
    text: &str,
    keys: &AgeKeys,
) -> Result<Zeroizing<Vec<u8>>, Refused> {
    let copy = checked_copy(format, text)?;
    sops.decrypt(copy.path(), format, keys)
        .map_err(Refused::Sops)
}

/// A private copy of `text`, once its metadata shows that only age keys
/// hold its data key: `sops` may only ever see these checked bytes.
fn checked_copy(format: Format, text: &str) -> Result<tempfile::NamedTempFile, Refused> {
    let meta = Metadata::read(format, text).map_err(|_| Refused::NotSops)?;
    if !only_age_keys(&meta) {
        return Err(Refused::NonAge);
    }
    let failed = |e: std::io::Error| {
        Refused::Sops(SopsFailure::Failed {
            detail: format!("can't make a private copy of the file for sops: {e}"),
        })
    };
    let mut copy = tempfile::Builder::new()
        .prefix("klavo-")
        .tempfile()
        .map_err(failed)?;
    copy.write_all(text.as_bytes())
        .and_then(|()| copy.flush())
        .map_err(failed)?;
    Ok(copy)
}

/// Why a file wasn't re-keyed.
pub(super) enum Rekey {
    /// `sops` wasn't run, or failed.
    Refused(Refused),
    /// What `sops` wrote isn't for exactly the recipients and rules asked
    /// for; nothing may be written.
    Output(Error),
}

/// `text`, the content of a sops file, re-keyed for exactly `recipients`
/// with every encrypted value left as it is, after checking that this is
/// what `sops` produced. Like [`decrypt`], these exact bytes are checked and
/// handed to `sops` through a private copy, so sops's messages name that
/// copy, not the file. `path` only names the file in errors.
pub(super) fn updatekeys(
    sops: &Sops,
    path: &str,
    format: Format,
    text: &str,
    recipients: &[String],
    rules: &Rules,
    keys: &AgeKeys,
) -> Result<String, Rekey> {
    let copy = checked_copy(format, text).map_err(Rekey::Refused)?;
    let out = sops
        .updatekeys(copy.path(), format, recipients, rules, keys)
        .map_err(|f| Rekey::Refused(Refused::Sops(f)))?;
    check_output(format, &out, recipients, rules)
        .map_err(|reason| Rekey::Output(output_error(path, reason)))?;
    Ok(out)
}

/// Where the plaintext handed to [`encrypt`] comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Plain {
    /// Klavo built it from a document it parsed.
    Built,
    /// Someone typed it in the editor.
    Edited,
}

/// `plain` encrypted for `recipients` under `rules`, after checking that
/// this is what `sops` produced. `path` only names the file in errors.
pub(super) fn encrypt(
    sops: &Sops,
    path: &str,
    format: Format,
    plain: &[u8],
    source: Plain,
    recipients: &[String],
    rules: &Rules,
) -> Result<String, Error> {
    let text = match sops.encrypt(plain, format, recipients, rules) {
        Ok(text) => text,
        // sops couldn't take what was typed: say so, so it can be fixed.
        Err(SopsFailure::Unreadable { .. }) if source == Plain::Edited => {
            return Err(Error::EditedFileInvalid {
                reason: format!("sops can't read it as {}", format_name(format)),
            });
        }
        Err(SopsFailure::HasSopsSection { .. }) if source == Plain::Edited => {
            return Err(Error::EditedFileInvalid {
                reason: match format {
                    Format::Ini => "it has a `[sops]` section, which sops keeps for itself: remove the `[sops]` section".to_string(),
                    _ => "it has a `sops` entry, which sops keeps for itself: remove the `sops` entry".to_string(),
                },
            });
        }
        Err(failure) => {
            return Err(Error::CantUse {
                path: clean_line(path).into_owned(),
                reason: failure_reason(
                    path,
                    &format!("encrypt it as {}", type_name(format)),
                    failure,
                ),
            });
        }
    };
    check_output(format, &text, recipients, rules).map_err(|reason| output_error(path, reason))?;
    Ok(text)
}

/// The error for output of `sops` that isn't what Klavo asked for.
fn output_error(path: &str, reason: &str) -> Error {
    Error::SopsOutput {
        path: clean_line(path).into_owned(),
        reason: reason.to_string(),
    }
}

/// Whether `text` is encrypted for exactly `recipients`, with `rules`
/// (except for binary files, where sops keeps no rules).
fn check_output(
    format: Format,
    text: &str,
    recipients: &[String],
    rules: &Rules,
) -> Result<(), &'static str> {
    let meta = Metadata::read(format, text).map_err(|_| "has no sops metadata Klavo can read")?;
    if !only_age_keys(&meta) {
        return Err("is also encrypted for keys that aren't age keys");
    }
    let have: BTreeSet<&str> = meta.age.iter().map(|s| s.recipient.as_str()).collect();
    let want: BTreeSet<&str> = recipients.iter().map(String::as_str).collect();
    if have != want || meta.age.len() != have.len() {
        return Err("is for other recipients than the group's members");
    }
    if format != Format::Binary && meta.rules != *rules {
        return Err("has other encryption rules than the group's");
    }
    Ok(())
}

/// What to tell someone none of whose keys is a recipient of the file.
pub(super) const NOT_A_RECIPIENT: &str = "none of your keys is one of its recipients, so you aren't in its group: ask a member to add you with `klavo grant` and run `klavo sync`";

/// The error for a failed `sops decrypt` of `path`.
pub(super) fn decrypt_error(path: &str, failure: SopsFailure) -> Error {
    Error::CantUse {
        path: clean_line(path).into_owned(),
        reason: failure_reason(path, "decrypt it", failure),
    }
}

/// What to run after a failure Klavo can't explain.
const AGAIN: &str = "run the command again; if it keeps failing, report it at https://github.com/rustware/klavo/issues";

/// Why `sops` couldn't do `action` (`decrypt it`, `re-key it`, …) to the
/// file at `path`. Only Klavo's own text: sops's messages can quote the
/// plaintext, so they are never part of it.
pub(super) fn failure_reason(path: &str, action: &str, failure: SopsFailure) -> String {
    match failure {
        SopsFailure::NotARecipient => NOT_A_RECIPIENT.to_string(),
        SopsFailure::Tampered => format!(
            "it was changed without its key, so sops refuses it: restore it with `git checkout -- {}`",
            clean_line(path)
        ),
        SopsFailure::Failed { detail } => {
            format!("sops couldn't {action}: {detail}; {AGAIN}")
        }
        other => format!(
            "sops couldn't {action} ({}): {AGAIN}",
            other.status().unwrap_or_default()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> String {
        age::x25519::Identity::generate().to_public().to_string()
    }

    /// A YAML sops file's text with this metadata; nothing in it decrypts.
    fn yaml(recipients: &[&str], extra: &str, rules: &str) -> String {
        let mut text =
            String::from("a: ENC[AES256_GCM,data:eg==,iv:x,tag:y,type:str]\nsops:\n    age:\n");
        for r in recipients {
            text.push_str(&format!(
                "        - recipient: {r}\n          enc: |\n            -----BEGIN AGE ENCRYPTED FILE-----\n            YWdl\n            -----END AGE ENCRYPTED FILE-----\n"
            ));
        }
        text.push_str(extra);
        text.push_str("    lastmodified: \"2026-12-09T09:32:20Z\"\n    mac: ENC[AES256_GCM,data:eg==,iv:x,tag:y,type:str]\n");
        text.push_str(rules);
        text.push_str("    version: 3.13.3\n");
        text
    }

    const DEFAULT_RULES: &str = "    unencrypted_suffix: _unencrypted\n";

    #[test]
    fn output_for_exactly_the_asked_recipients_and_rules_passes() {
        let (a, b) = (key(), key());
        let text = yaml(&[&b, &a], "", DEFAULT_RULES);
        assert_eq!(
            check_output(Format::Yaml, &text, &[a, b], &Rules::sops_default()),
            Ok(())
        );
    }

    #[test]
    fn output_for_other_recipients_fails() {
        let (a, b, c) = (key(), key(), key());
        let rules = Rules::sops_default();
        for have in [vec![&a], vec![&a, &b, &c], vec![&a, &c], vec![&a, &b, &b]] {
            let have: Vec<&str> = have.into_iter().map(String::as_str).collect();
            let text = yaml(&have, "", DEFAULT_RULES);
            assert!(
                check_output(Format::Yaml, &text, &[a.clone(), b.clone()], &rules).is_err(),
                "{have:?}"
            );
        }
    }

    #[test]
    fn output_with_other_rules_fails() {
        let a = key();
        let text = yaml(&[&a], "", "    encrypted_regex: ^password$\n");
        assert!(check_output(Format::Yaml, &text, &[a], &Rules::sops_default()).is_err());
    }

    #[test]
    fn output_with_other_keys_or_no_metadata_fails() {
        let a = key();
        let rules = Rules::sops_default();
        for extra in [
            "    kms:\n        - arn: arn:aws:kms:x\n",
            "    hckms:\n        - key_id: x\n",
            "    future_kms:\n        - id: x\n",
        ] {
            let text = yaml(&[&a], extra, DEFAULT_RULES);
            assert!(
                check_output(Format::Yaml, &text, std::slice::from_ref(&a), &rules).is_err(),
                "{extra}"
            );
        }
        assert!(check_output(Format::Yaml, "a: 1\n", &[a], &rules).is_err());
    }

    /// The check happens before `sops` runs: this one doesn't exist, so
    /// reaching it would fail differently.
    #[test]
    fn files_with_other_keys_are_never_handed_to_sops() {
        let sops = Sops::at(std::path::PathBuf::from("/nonexistent/sops"));
        let keys = AgeKeys::from_identities(&[age::x25519::Identity::generate()]);
        let a = key();
        for extra in [
            "    kms:\n        - arn: arn:aws:kms:x\n",
            "    pgp:\n        - fp: ABCD\n",
            "    hckms:\n        - key_id: x\n",
            "    future_kms:\n        - id: x\n",
        ] {
            let text = yaml(&[&a], extra, DEFAULT_RULES);
            assert!(
                matches!(
                    decrypt(&sops, Format::Yaml, &text, &keys),
                    Err(Refused::NonAge)
                ),
                "{extra}"
            );
            let rekeyed = updatekeys(
                &sops,
                "s/a.yaml",
                Format::Yaml,
                &text,
                std::slice::from_ref(&a),
                &Rules::sops_default(),
                &keys,
            );
            assert!(
                matches!(rekeyed, Err(Rekey::Refused(Refused::NonAge))),
                "{extra}"
            );
        }
        assert!(matches!(
            decrypt(&sops, Format::Yaml, "a: 1\n", &keys),
            Err(Refused::NotSops)
        ));
    }

    #[test]
    fn failures_say_what_to_do() {
        let text = |f| decrypt_error("s/a.yaml", f).to_string();
        assert!(text(SopsFailure::Tampered).contains("`git checkout -- s/a.yaml`"));
        assert!(text(SopsFailure::NotARecipient).contains("klavo grant"));
        assert_eq!(
            text(SopsFailure::Exited { code: Some(25) }),
            "can't use `s/a.yaml`: sops couldn't decrypt it (exit status 25): run the command again; if it keeps failing, report it at https://github.com/rustware/klavo/issues"
        );
        assert_eq!(
            text(SopsFailure::Exited { code: None }),
            "can't use `s/a.yaml`: sops couldn't decrypt it (stopped by a signal): run the command again; if it keeps failing, report it at https://github.com/rustware/klavo/issues"
        );
        assert_eq!(
            text(SopsFailure::Failed {
                detail: "can't run sops at /x/sops: Permission denied".into(),
            }),
            "can't use `s/a.yaml`: sops couldn't decrypt it: can't run sops at /x/sops: Permission denied; run the command again; if it keeps failing, report it at https://github.com/rustware/klavo/issues"
        );
    }
}
