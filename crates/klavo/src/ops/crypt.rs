//! Decrypting and encrypting repository files with `sops`, and the checks
//! around both.
//!
//! `sops` acts on every key a file's own metadata lists, KMS and PGP
//! included, so only files whose keys are all age keys are decrypted. What
//! `sops` encrypts is never trusted blindly: its recipients and rules must be
//! exactly the ones asked for before anything is written.

use std::collections::BTreeSet;
use std::io::Write;

use zeroize::Zeroizing;

use crate::Error;
use crate::sops::format::stores::is_enc;
use crate::sops::format::{Entry, Format, Metadata, Node, PlainDoc, Rules, Scalar, SopsFile};
use crate::sops::{AgeKeys, Sops, SopsFailure, type_name};
use crate::term::clean_line;

/// Why a file wasn't decrypted.
pub(super) enum Refused {
    /// Its metadata lists keys that aren't age keys, which `sops` would try,
    /// or, with `unchecked_syntax`, it is an INI file whose key list Klavo
    /// can't check.
    NonAge {
        unchecked_syntax: bool,
    },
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
    if !meta.age_only() {
        return Err(Refused::NonAge {
            unchecked_syntax: meta.unchecked_syntax_only(),
        });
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
    if !meta.age_only() {
        return Err(crate::files::non_age_reason(meta.unchecked_syntax_only()));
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

/// Where in a document a value or comment is: the keys leading to it.
#[derive(Debug, PartialEq)]
pub(super) enum Spot {
    Value(Vec<String>),
    Comment(Vec<String>),
}

/// How messages name a spot: `` `db.password` ``, `` a comment under `db` ``.
pub(super) fn spot_text(spot: &Spot) -> String {
    match spot {
        Spot::Value(path) => format!("`{}`", clean_line(&path.join("."))),
        Spot::Comment(path) if path.is_empty() => "a comment at the top of the file".to_string(),
        Spot::Comment(path) => format!("a comment under `{}`", clean_line(&path.join("."))),
    }
}

/// The first value or comment encrypted in `before` that `after`, the same
/// document encrypted again, stores in plain text. `Err` when either isn't
/// a sops file Klavo can read, or they don't hold the same document. INI
/// and binary files aren't looked into.
///
/// With `kubernetes` (the new rules are [`Rules::kubernetes`]) and `after`
/// a Kubernetes Secret, the fields in [`K8S_PLAIN`] may become plain text.
fn newly_plain(
    format: Format,
    before: &str,
    after: &str,
    kubernetes: bool,
) -> Result<Option<Spot>, ()> {
    if matches!(format, Format::Ini | Format::Binary) {
        return Ok(None);
    }
    let before = SopsFile::parse(format, before).map_err(|_| ())?;
    let after = SopsFile::parse(format, after).map_err(|_| ())?;
    let k8s = kubernetes && super::values::is_k8s_secret(&after.tree);
    newly_plain_in(&before.tree, &after.tree, &mut Vec::new(), &|path| {
        k8s && k8s_plain(path)
    })
}

/// The top-level fields of a Kubernetes Secret that say what it is, not
/// what it holds: the Kubernetes rules leave them in plain text, as Flux
/// and KSOPS need them.
pub(super) const K8S_PLAIN: [&str; 5] = ["apiVersion", "kind", "metadata", "type", "immutable"];

/// Whether a value at `path` is under one of [`K8S_PLAIN`].
pub(super) fn k8s_plain(path: &[String]) -> bool {
    path.first()
        .is_some_and(|k| K8S_PLAIN.contains(&k.as_str()))
}

fn newly_plain_in(
    before: &Node,
    after: &Node,
    path: &mut Vec<String>,
    allowed: &dyn Fn(&[String]) -> bool,
) -> Result<Option<Spot>, ()> {
    let encrypted = |s: &Scalar| matches!(s, Scalar::Str(v) if is_enc(v));
    match (before, after) {
        (Node::Scalar(b), Node::Scalar(a)) => Ok(
            (encrypted(b) && !encrypted(a) && !allowed(path)).then(|| Spot::Value(path.clone()))
        ),
        (Node::Map(b), Node::Map(a)) | (Node::List(b), Node::List(a)) if b.len() == a.len() => {
            for pair in b.iter().zip(a) {
                let found = match pair {
                    (Entry::Pair(kb, vb), Entry::Pair(ka, va)) if kb == ka => {
                        path.push(kb.clone());
                        let found = newly_plain_in(vb, va, path, allowed);
                        path.pop();
                        found?
                    }
                    (Entry::Item(vb), Entry::Item(va)) => newly_plain_in(vb, va, path, allowed)?,
                    (Entry::Comment(cb), Entry::Comment(ca)) => {
                        (is_enc(&cb.text) && !is_enc(&ca.text)).then(|| Spot::Comment(path.clone()))
                    }
                    _ => return Err(()),
                };
                if found.is_some() {
                    return Ok(found);
                }
            }
            Ok(None)
        }
        _ => Err(()),
    }
}

/// Checks that `after`, what `sops` made of `before` under new rules,
/// leaves nothing in plain text that `before` encrypts: Klavo predicts
/// what rules encrypt, but `sops` reads some regexes differently. `path`
/// only names the file in errors.
pub(super) fn check_still_encrypted(
    path: &str,
    format: Format,
    before: &str,
    after: &str,
    kubernetes: bool,
) -> Result<(), Error> {
    match newly_plain(format, before, after, kubernetes) {
        Ok(None) => Ok(()),
        Ok(Some(spot)) => Err(Error::WouldExpose {
            path: clean_line(path).into_owned(),
            what: spot_text(&spot),
        }),
        Err(()) => Err(output_error(
            path,
            "doesn't hold the same document as the file it replaces",
        )),
    }
}

/// Whether `plain` holds a value but `out`, what `sops` encrypted it to,
/// stores none of them encrypted. `path` only names the file in errors.
pub(super) fn encrypts_nothing(
    path: &str,
    format: Format,
    plain: &str,
    out: &str,
) -> Result<bool, Error> {
    match format {
        Format::Yaml | Format::Json | Format::Dotenv => {
            let out = SopsFile::parse(format, out)
                .map_err(|_| output_error(path, "can't be read back"))?;
            // Text that can't be read is taken to hold a value.
            let has_value = match PlainDoc::parse(format, plain) {
                Ok(doc) => holds(&doc.tree, &|s| !s.sops_bytes().is_empty()),
                Err(_) => true,
            };
            Ok(has_value && !holds(&out.tree, &|s| matches!(s, Scalar::Str(v) if is_enc(v))))
        }
        // Encrypted comments don't count: only key lines do.
        Format::Ini => Ok(ini_values(plain).any(|v| !matches!(v, "" | "\"\"" | "''"))
            && !ini_values(before_sops_section(out)).any(is_enc)),
        Format::Binary => Ok(false),
    }
}

/// The keys of `after` (the text just encrypted to `out`) that are new or
/// changed since `before` and that `out` stores in plain text, named by
/// their path joined with `.`. Empty values are left out. Meant for
/// telling people: the callers have parsed all three texts, so one that
/// can't be read here simply gives no keys. Keys that appear twice are
/// matched occurrence by occurrence.
pub(super) fn plain_keys(format: Format, before: &str, after: &str, out: &str) -> Vec<String> {
    let mut keys = Vec::new();
    match format {
        Format::Yaml | Format::Json | Format::Dotenv => {
            let (Ok(after), Ok(out)) =
                (PlainDoc::parse(format, after), SopsFile::parse(format, out))
            else {
                return keys;
            };
            let before = PlainDoc::parse(format, before).ok();
            plain_keys_in(
                before.as_ref().map(|d| &d.tree),
                &after.tree,
                Some(&out.tree),
                &mut Vec::new(),
                &mut keys,
            );
        }
        Format::Ini => {
            let before: Vec<_> = ini_entries(before).collect();
            let out: Vec<_> = ini_entries(before_sops_section(out)).collect();
            let mut seen: Vec<String> = Vec::new();
            for (key, value) in ini_entries(after) {
                let nth = seen.iter().filter(|k| **k == key).count();
                seen.push(key.clone());
                let stored = |list: &[(String, &'_ str)]| -> Option<String> {
                    list.iter()
                        .filter(|(k, _)| *k == key)
                        .nth(nth)
                        .map(|(_, v)| v.to_string())
                };
                if !matches!(value, "" | "\"\"" | "''")
                    && stored(&before).as_deref() != Some(value)
                    && !stored(&out).is_some_and(|v| is_enc(&v))
                {
                    keys.push(key);
                }
            }
        }
        Format::Binary => {}
    }
    keys
}

fn plain_keys_in(
    before: Option<&Node>,
    after: &Node,
    out: Option<&Node>,
    path: &mut Vec<String>,
    keys: &mut Vec<String>,
) {
    match after {
        Node::Scalar(a) => {
            let changed = !matches!(before, Some(Node::Scalar(b)) if b == a);
            let encrypted = matches!(out, Some(Node::Scalar(Scalar::Str(v))) if is_enc(v));
            if changed && !a.sops_bytes().is_empty() && !encrypted {
                keys.push(path.join("."));
            }
        }
        Node::Map(entries) => {
            let mut seen: Vec<&str> = Vec::new();
            for entry in entries {
                if let Entry::Pair(key, value) = entry {
                    let nth = seen.iter().filter(|k| **k == key).count();
                    seen.push(key);
                    path.push(key.clone());
                    let (b, o) = (member(before, key, nth), member(out, key, nth));
                    plain_keys_in(b, value, o, path, keys);
                    path.pop();
                }
            }
        }
        Node::List(entries) => {
            for (at, value) in items(entries).enumerate() {
                path.push(at.to_string());
                plain_keys_in(item(before, at), value, item(out, at), path, keys);
                path.pop();
            }
        }
    }
}

/// The value of the `nth` (from 0) `key` in a map node.
fn member<'a>(node: Option<&'a Node>, key: &str, nth: usize) -> Option<&'a Node> {
    match node {
        Some(Node::Map(entries)) => entries
            .iter()
            .filter_map(|e| match e {
                Entry::Pair(k, v) if k == key => Some(v),
                _ => None,
            })
            .nth(nth),
        _ => None,
    }
}

/// The `at`th value of a list node, comments not counted.
fn item(node: Option<&Node>, at: usize) -> Option<&Node> {
    match node {
        Some(Node::List(entries)) => items(entries).nth(at),
        _ => None,
    }
}

fn items(entries: &[Entry]) -> impl Iterator<Item = &Node> {
    entries.iter().filter_map(|e| match e {
        Entry::Item(v) => Some(v),
        _ => None,
    })
}

/// The key lines of an INI text as (`section.key`, trimmed value).
fn ini_entries(text: &str) -> impl Iterator<Item = (String, &str)> {
    let mut section = String::new();
    text.lines().filter_map(move |line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            return None;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            return None;
        }
        let at = line.find(['=', ':'])?;
        let key = line[..at].trim();
        let key = if section.is_empty() {
            key.to_string()
        } else {
            format!("{section}.{key}")
        };
        Some((key, line[at + 1..].trim()))
    })
}

/// Whether a value in `node` (not a comment) is `wanted`.
fn holds(node: &Node, wanted: &dyn Fn(&Scalar) -> bool) -> bool {
    match node {
        Node::Scalar(s) => wanted(s),
        Node::Map(entries) | Node::List(entries) => entries.iter().any(|e| match e {
            Entry::Pair(_, v) | Entry::Item(v) => holds(v, wanted),
            Entry::Comment(_) => false,
        }),
    }
}

/// The values of an INI text's key lines, trimmed: what follows the first
/// `=` or `:` of each line that isn't blank, a comment or a `[section]`.
fn ini_values(text: &str) -> impl Iterator<Item = &str> {
    ini_entries(text).map(|(_, value)| value)
}

/// An INI text up to its `[sops]` line.
fn before_sops_section(text: &str) -> &str {
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if line.trim() == "[sops]" {
            return &text[..at];
        }
        at += line.len();
    }
    text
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

    /// `body`, followed by the metadata [`yaml`] writes.
    fn with_body(body: &str) -> String {
        let meta = yaml(&[&key()], "", DEFAULT_RULES);
        let at = meta.find("sops:\n").unwrap();
        format!("{body}{}", &meta[at..])
    }

    const E: &str = "ENC[AES256_GCM,data:eg==,iv:x,tag:y,type:str]";
    const C: &str = "ENC[AES256_GCM,data:eg==,iv:x,tag:y,type:comment]";

    fn plain_between(before: &str, after: &str) -> Result<Option<Spot>, ()> {
        newly_plain(Format::Yaml, &with_body(before), &with_body(after), false)
    }

    #[test]
    fn newly_plain_finds_a_value_left_plain() {
        assert_eq!(
            plain_between(&format!("a: {E}\nb: {E}\n"), &format!("a: {E}\nb: x\n")),
            Ok(Some(Spot::Value(vec!["b".to_string()])))
        );
    }

    #[test]
    fn newly_plain_ignores_what_was_plain() {
        let body = format!("a: {E}\nb: x\n");
        assert_eq!(plain_between(&body, &body), Ok(None));
    }

    #[test]
    fn newly_plain_finds_a_comment_left_plain() {
        assert_eq!(
            plain_between(&format!("#{C}\na: {E}\n"), &format!("# note\na: {E}\n")),
            Ok(Some(Spot::Comment(Vec::new())))
        );
    }

    #[test]
    fn newly_plain_refuses_another_document() {
        assert_eq!(
            plain_between(&format!("a: {E}\n"), &format!("a: {E}\nc: {E}\n")),
            Err(())
        );
    }

    #[test]
    fn plain_keys_in_ini_are_named_by_section() {
        let after = "top = 1\n[db]\nuser = ana\npassword = p\nempty =\n";
        let out = "top = ENC[AES256_GCM,data:x]\n[db]\nuser = ana\npassword = ENC[AES256_GCM,data:y]\nempty =\n\n[sops]\n";
        let named = |before: &str| plain_keys(Format::Ini, before, after, out);
        assert_eq!(named(""), vec!["db.user".to_string()]);
        assert!(named("top = 1\n[db]\nuser = ana\n").is_empty());
    }

    #[test]
    fn plain_keys_in_ini_match_repeated_keys_in_turn() {
        let enc = "ENC[AES256_GCM,data:x]";
        let after = "k = a\nk = b\n";
        let out = format!("k = {enc}\nk = b\n\n[sops]\n");
        assert_eq!(
            plain_keys(Format::Ini, "k = a\nk = a\n", after, &out),
            vec!["k".to_string()]
        );
        assert!(plain_keys(Format::Ini, "k = a\nk = b\n", after, &out).is_empty());
    }

    #[test]
    fn encrypts_nothing_cases() {
        let yaml_case = |plain: &str, out: &str| {
            encrypts_nothing("s/a.yaml", Format::Yaml, plain, &with_body(out)).unwrap()
        };
        assert!(yaml_case("a: x\n", "a: x\n"));
        assert!(!yaml_case("a: x\n", &format!("a: {E}\n")));
        assert!(!yaml_case("a: ''\n", "a: ''\n"));

        let ini = |out: &str| encrypts_nothing("s/a.ini", Format::Ini, "[s]\nA = 1\n", out);
        let meta = "\n[sops]\nmac = E\nlastmodified = x\nversion = 3.13.3\n";
        assert!(ini(&format!("[s]\nA = 1\n{meta}")).unwrap());
        assert!(!ini(&format!("[s]\nA = {E}\n{meta}")).unwrap());
        // An encrypted comment isn't an encrypted value.
        let commented = |out: &str| {
            encrypts_nothing("s/a.ini", Format::Ini, "[s]\n; note\nA = 1\n", out).unwrap()
        };
        assert!(commented(&format!("[s]\n; {C}\nA = 1\n{meta}")));
        assert!(!commented(&format!("[s]\n; {C}\nA = {E}\n{meta}")));
    }

    #[test]
    fn spots_are_named_by_their_path() {
        let path = |p: &[&str]| p.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            spot_text(&Spot::Value(path(&["db", "password"]))),
            "`db.password`"
        );
        assert_eq!(
            spot_text(&Spot::Comment(path(&["db"]))),
            "a comment under `db`"
        );
        assert_eq!(
            spot_text(&Spot::Comment(Vec::new())),
            "a comment at the top of the file"
        );
        assert_eq!(spot_text(&Spot::Value(path(&["a\nb"]))), "`a\\u{A}b`");
    }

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
                    Err(Refused::NonAge {
                        unchecked_syntax: false
                    })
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
                matches!(
                    rekeyed,
                    Err(Rekey::Refused(Refused::NonAge {
                        unchecked_syntax: false
                    }))
                ),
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
