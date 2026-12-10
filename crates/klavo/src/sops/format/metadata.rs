//! The `sops` block of a file.

use crate::sops::format::stores::{Format, dotenv, json, yaml};
use crate::sops::format::tree::{Entry, Node, Scalar};
use crate::sops::format::{Error, Rules};

/// One recipient's copy of the data key.
#[derive(Clone, Debug, PartialEq)]
pub struct AgeStanza {
    pub recipient: String,
    /// The data key, age-encrypted and ASCII-armored.
    pub enc: String,
}

/// The `sops` block of a file.
#[derive(Clone, Debug, PartialEq)]
pub struct Metadata {
    pub age: Vec<AgeStanza>,
    pub(crate) lastmodified: String,
    /// The encrypted MAC, `ENC[…]`.
    pub mac: String,
    pub rules: Rules,
    pub version: String,
    /// Names of non-empty key sections other than age (kms, pgp, …). In an
    /// INI file, every non-empty field Klavo doesn't know is one.
    pub non_age: Vec<String>,
    /// An INI file with a line Klavo can't be sure `sops` reads the same way
    /// (a value that may span lines, a quoted key, a `sops` header with more
    /// on its line): its key list can't be trusted.
    pub unchecked_syntax: bool,
    /// Entries Klavo doesn't interpret.
    pub(crate) extra: Vec<(String, Node)>,
}

const KEY_SECTIONS: [&str; 7] = [
    "kms",
    "gcp_kms",
    "hckms",
    "azure_kv",
    "hc_vault",
    "pgp",
    "key_groups",
];

impl Metadata {
    /// Reads the metadata of a sops file in any of the five formats, without
    /// decrypting anything. [`Error::NoMetadata`] if the text isn't a sops file
    /// of that format. A binary or INI file that doesn't hold sops metadata is
    /// just another file, so it is never a parse error.
    pub fn read(format: Format, text: &str) -> Result<Metadata, Error> {
        let node = match format {
            Format::Yaml => {
                if let Some((line, c)) = yaml::sops_line_break(text) {
                    return Err(Error::Parse {
                        line,
                        message: format!(
                            "a U+{:04X} character, which sops reads as a line break",
                            c as u32
                        ),
                    });
                }
                yaml::parse(text)?.1
            }
            Format::Json => json::parse(text)?.1,
            Format::Dotenv => dotenv::parse(text)?.1,
            Format::Binary => json::parse(text).ok().and_then(|(_, meta)| meta),
            Format::Ini => return ini(text),
        };
        Metadata::from_node(&node.ok_or(Error::NoMetadata)?)
    }

    /// Reads a `sops` block.
    pub(crate) fn from_node(node: &Node) -> Result<Metadata, Error> {
        let Node::Map(entries) = node else {
            return Err(Error::NoMetadata);
        };
        let (mut age, mut lastmodified, mut mac, mut version) = (Vec::new(), None, None, None);
        let mut rules = Rules::default();
        let (mut non_age, mut extra) = (Vec::new(), Vec::new());
        for entry in entries {
            let Entry::Pair(key, value) = entry else {
                continue;
            };
            let text = || scalar_text(value);
            match key.as_str() {
                "age" => age = age_stanzas(value)?,
                "lastmodified" => lastmodified = text(),
                "mac" => mac = text(),
                "version" => version = text(),
                "unencrypted_suffix" => rules.unencrypted_suffix = text(),
                "encrypted_suffix" => rules.encrypted_suffix = text(),
                "unencrypted_regex" => rules.unencrypted_regex = text(),
                "encrypted_regex" => rules.encrypted_regex = text(),
                "unencrypted_comment_regex" => rules.unencrypted_comment_regex = text(),
                "encrypted_comment_regex" => rules.encrypted_comment_regex = text(),
                "mac_only_encrypted" => {
                    rules.mac_only_encrypted = matches!(value, Node::Scalar(Scalar::Bool(true)))
                        || text().as_deref() == Some("true")
                }
                other => {
                    if KEY_SECTIONS.contains(&other) && !is_empty(value) {
                        non_age.push(other.to_string());
                    }
                    extra.push((key.clone(), value.clone()));
                }
            }
        }
        Ok(Metadata {
            age,
            lastmodified: lastmodified.ok_or(Error::NoMetadata)?,
            mac: mac.ok_or(Error::NoMetadata)?,
            rules,
            version: version.unwrap_or_default(),
            non_age,
            unchecked_syntax: false,
            extra,
        })
    }

    /// Whether only age recipients hold the data key: no other kind of key
    /// is listed, no section Klavo doesn't know holds anything, since it may
    /// be a kind of key a newer sops reads, and the key list can be trusted.
    pub fn age_only(&self) -> bool {
        self.non_age.is_empty() && !self.unchecked_syntax && !self.unknown_sections()
    }

    /// Whether the only reason the file isn't age-only is INI syntax Klavo
    /// can't check.
    pub fn unchecked_syntax_only(&self) -> bool {
        self.unchecked_syntax && self.non_age.is_empty() && !self.unknown_sections()
    }

    fn unknown_sections(&self) -> bool {
        self.extra.iter().any(|(_, value)| match value {
            Node::Map(entries) | Node::List(entries) => !entries.is_empty(),
            Node::Scalar(_) => false,
        })
    }
}

/// The `[sops]` fields Klavo reads besides the age keys. Any other
/// non-empty field may hold the data key for another kind of key.
const INI_SCALARS: [&str; 10] = [
    "lastmodified",
    "mac",
    "version",
    "unencrypted_suffix",
    "encrypted_suffix",
    "unencrypted_regex",
    "encrypted_regex",
    "unencrypted_comment_regex",
    "encrypted_comment_regex",
    "mac_only_encrypted",
];

/// The `[sops]` section of an INI file, where sops flattens the metadata into
/// keys such as `age__list_0__map_recipient` and `encrypted_regex`.
///
/// sops reads INI files with go-ini, and Klavo reads them the same way, line
/// by line: a leading byte order mark is dropped, only a section named
/// exactly `sops` holds the metadata, a key ends at the first `=` or `:`,
/// names match in any letter case, and the last of a repeated key counts.
/// Values are read as go-ini reads a value on one line. A key for another
/// kind of key counts if any copy of it holds something, so an empty copy
/// can't hide one.
///
/// Any line go-ini may read differently makes the syntax unchecked: a value
/// that may go on to the next lines, a quoted key, a line go-ini refuses, or
/// a `sops` header with more on its line.
fn ini(text: &str) -> Result<Metadata, Error> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut found = false;
    let mut in_sops = false;
    let mut unchecked = false;
    // Every copy of every key, in order.
    let mut copies: Vec<(String, &str)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') {
            match line.rfind(']').map(|end| &line[1..end]) {
                Some(name) if !name.is_empty() => {
                    in_sops = name.trim() == "sops";
                    unchecked |= in_sops && line != "[sops]";
                    found |= in_sops;
                }
                _ => unchecked = true,
            }
            continue;
        }
        match ini_line(line) {
            Some((key, value)) if in_sops => copies.push((key.to_ascii_lowercase(), value)),
            Some(_) => {}
            None => unchecked = true,
        }
    }
    if !found {
        return Err(Error::NoMetadata);
    }
    // The values Klavo reads: the last copy of each key.
    let mut fields: Vec<(&str, &str)> = Vec::new();
    for (key, value) in &copies {
        match fields.iter_mut().find(|(k, _)| k == key) {
            Some(field) => field.1 = value,
            None => fields.push((key, value)),
        }
    }
    let get = |name: &str| {
        fields
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.to_string())
    };

    // Anything other than an age key or a known field that holds something,
    // in any copy, may be another kind of key.
    let mut non_age: Vec<String> = Vec::new();
    for (key, value) in &copies {
        if value.is_empty() || key.starts_with("age__") || INI_SCALARS.contains(&key.as_str()) {
            continue;
        }
        let section = key.split("__").next().unwrap_or(key);
        if !non_age.iter().any(|s| s == section) {
            non_age.push(section.to_string());
        }
    }

    // `age__list_<n>__map_recipient` and `..._enc`, in list order.
    let mut stanzas: Vec<(usize, Option<&str>, Option<&str>)> = Vec::new();
    for (key, value) in &fields {
        let Some(rest) = key.strip_prefix("age__") else {
            continue;
        };
        let Some((n, field)) = rest
            .strip_prefix("list_")
            .and_then(|rest| rest.split_once("__map_"))
        else {
            continue;
        };
        let Ok(n) = n.parse::<usize>() else {
            continue;
        };
        let at = match stanzas.iter().position(|s| s.0 == n) {
            Some(at) => at,
            None => {
                stanzas.push((n, None, None));
                stanzas.len() - 1
            }
        };
        match field {
            "recipient" => stanzas[at].1 = Some(value),
            "enc" => stanzas[at].2 = Some(value),
            _ => {}
        }
    }
    stanzas.sort_by_key(|s| s.0);
    let mut age = Vec::new();
    for (_, recipient, enc) in stanzas {
        match (recipient, enc) {
            (Some(recipient), Some(enc)) => age.push(AgeStanza {
                recipient: recipient.to_string(),
                // The key's lines are joined with a literal `\n`.
                enc: enc.replace("\\n", "\n"),
            }),
            // An entry with one field only: sops would still read it.
            _ => unchecked = true,
        }
    }

    let rules = Rules {
        unencrypted_suffix: get("unencrypted_suffix"),
        encrypted_suffix: get("encrypted_suffix"),
        unencrypted_regex: get("unencrypted_regex"),
        encrypted_regex: get("encrypted_regex"),
        unencrypted_comment_regex: get("unencrypted_comment_regex"),
        encrypted_comment_regex: get("encrypted_comment_regex"),
        mac_only_encrypted: get("mac_only_encrypted").as_deref() == Some("true"),
    };
    Ok(Metadata {
        age,
        lastmodified: get("lastmodified").ok_or(Error::NoMetadata)?,
        mac: get("mac").ok_or(Error::NoMetadata)?,
        rules,
        version: get("version").unwrap_or_default(),
        non_age,
        unchecked_syntax: unchecked,
        extra: Vec::new(),
    })
}

/// The key and value of a trimmed INI line, read as go-ini reads them, or
/// `None` if go-ini may read the line another way: a quoted key, which
/// go-ini reads to its closing quote; a key go-ini refuses; or a value that
/// may span lines.
fn ini_line(line: &str) -> Option<(&str, &str)> {
    if line.starts_with(['"', '`']) {
        return None;
    }
    let at = line.find(['=', ':'])?;
    let key = line[..at].trim();
    // go-ini refuses an empty key, and numbers a `-` key itself.
    if key.is_empty() || key == "-" {
        return None;
    }
    Some((key, ini_value(line[at + 1..].trim())?))
}

/// A trimmed INI value as go-ini reads it, or `None` if it may span lines.
///
/// A value opened by `"""` or a backtick ends at the last such quote on its
/// line, and goes on to the next lines if there is none. Any other value
/// that ends in `\` goes on to the next line. Otherwise an inline comment
/// (from `#` or `;`) is dropped, and then one pair of `"` or `'` quotes
/// around the whole value. sops quotes values that hold a backtick, `#` or
/// `;` this way.
fn ini_value(value: &str) -> Option<&str> {
    for quote in ["\"\"\"", "`"] {
        if let Some(rest) = value.strip_prefix(quote) {
            return rest.rfind(quote).map(|end| &rest[..end]);
        }
    }
    if value.ends_with('\\') {
        return None;
    }
    let value = value
        .find(['#', ';'])
        .map_or(value, |at| value[..at].trim());
    let around = |quote: char| {
        let inner = value.strip_prefix(quote)?.strip_suffix(quote)?;
        (!inner.contains(quote)).then_some(inner)
    };
    Some(around('"').or_else(|| around('\'')).unwrap_or(value))
}

fn scalar_text(n: &Node) -> Option<String> {
    match n {
        Node::Scalar(Scalar::Str(s)) => Some(s.clone()),
        Node::Scalar(other @ (Scalar::Int(_) | Scalar::Float(_) | Scalar::Bool(_))) => {
            String::from_utf8(other.sops_bytes()).ok()
        }
        _ => None,
    }
}

fn is_empty(n: &Node) -> bool {
    match n {
        Node::Map(e) | Node::List(e) => e.is_empty(),
        Node::Scalar(Scalar::Null) => true,
        Node::Scalar(Scalar::Str(s)) => s.is_empty(),
        Node::Scalar(_) => false,
    }
}

fn age_stanzas(n: &Node) -> Result<Vec<AgeStanza>, Error> {
    let Node::List(items) = n else {
        return Ok(Vec::new());
    };
    let incomplete = || {
        Error::Unsupported(
            "an age entry in the sops metadata without both a recipient and an enc".into(),
        )
    };
    let mut out = Vec::new();
    for item in items {
        let Entry::Item(node) = item else {
            continue;
        };
        let Node::Map(fields) = node else {
            return Err(incomplete());
        };
        // Like sops: field names match in any letter case, the last copy
        // counts, and other fields are ignored.
        let (mut recipient, mut enc) = (None, None);
        for f in fields {
            if let Entry::Pair(k, v) = f {
                if k.eq_ignore_ascii_case("recipient") {
                    recipient = Some(scalar_text(v));
                } else if k.eq_ignore_ascii_case("enc") {
                    enc = Some(scalar_text(v));
                }
            }
        }
        match (recipient.flatten(), enc.flatten()) {
            (Some(recipient), Some(enc)) => out.push(AgeStanza { recipient, enc }),
            _ => return Err(incomplete()),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sops::format::tree::{Entry, Node, Scalar};

    fn s(v: &str) -> Node {
        Node::Scalar(Scalar::Str(v.into()))
    }

    fn sample() -> Node {
        Node::Map(vec![
            Entry::Pair(
                "age".into(),
                Node::List(vec![Entry::Item(Node::Map(vec![
                    Entry::Pair(
                        "enc".into(),
                        s(
                            "-----BEGIN AGE ENCRYPTED FILE-----\nx\n-----END AGE ENCRYPTED FILE-----\n",
                        ),
                    ),
                    Entry::Pair("recipient".into(), s("age1abc")),
                ]))]),
            ),
            Entry::Pair("encrypted_regex".into(), s("^(data|stringData)$")),
            Entry::Pair("lastmodified".into(), s("2026-01-02T03:04:05Z")),
            Entry::Pair(
                "mac".into(),
                s("ENC[AES256_GCM,data:x,iv:y,tag:z,type:str]"),
            ),
            Entry::Pair("version".into(), s("3.13.3")),
        ])
    }

    #[test]
    fn from_node_reads_fields() {
        let m = Metadata::from_node(&sample()).unwrap();
        assert_eq!(m.age.len(), 1);
        assert_eq!(m.age[0].recipient, "age1abc");
        assert_eq!(
            m.rules.encrypted_regex.as_deref(),
            Some("^(data|stringData)$")
        );
        assert_eq!(m.rules.unencrypted_suffix, None);
        assert_eq!(m.lastmodified, "2026-01-02T03:04:05Z");
        assert_eq!(m.version, "3.13.3");
        assert!(m.age_only());
    }

    #[test]
    fn non_age_sections_are_kept_and_reported() {
        let mut n = sample();
        if let Node::Map(entries) = &mut n {
            entries.insert(
                2,
                Entry::Pair(
                    "kms".into(),
                    Node::List(vec![Entry::Item(Node::Map(vec![Entry::Pair(
                        "arn".into(),
                        s("arn:aws:kms:x"),
                    )]))]),
                ),
            );
        }
        let m = Metadata::from_node(&n).unwrap();
        assert!(!m.age_only());
        assert_eq!(m.non_age, vec!["kms".to_string()]);
    }

    #[test]
    fn ini_with_crlf_and_sops_section_not_last() {
        let text = "[sops]\r\nage__list_0__map_recipient = age1abc\r\nage__list_0__map_enc = x\\ny\r\nencrypted_regex = `^(a#b)$`\r\nlastmodified = 2026-01-02T03:04:05Z\r\nmac = ENC[m]\r\nversion = 3.13.3\r\n\r\n[db]\r\nage__list_9__map_recipient = age1other\r\nA = 1\r\n";
        let m = Metadata::read(Format::Ini, text).unwrap();
        assert_eq!(m.age.len(), 1);
        assert_eq!(m.age[0].recipient, "age1abc");
        assert_eq!(m.age[0].enc, "x\ny");
        assert_eq!(m.rules.encrypted_regex.as_deref(), Some("^(a#b)$"));
        assert_eq!(m.version, "3.13.3");
    }

    #[test]
    fn ini_values_are_read_as_go_ini_reads_them() {
        assert_eq!(ini_value("`a#b`"), Some("a#b"));
        assert_eq!(ini_value("\"\"\"a`b\"\"\""), Some("a`b"));
        assert_eq!(ini_value("`a` b ` c"), Some("a` b "));
        assert_eq!(ini_value("plain"), Some("plain"));
        assert_eq!(ini_value("x ; note"), Some("x"));
        assert_eq!(ini_value("#x"), Some(""));
        assert_eq!(ini_value("\" x \""), Some(" x "));
        assert_eq!(ini_value("'x'"), Some("x"));
        assert_eq!(ini_value("\"a\"b\""), Some("\"a\"b\""));
        assert_eq!(ini_value(""), Some(""));
        for spans in [
            "`", "`a", "\"\"\"", "\"\"\"\"", "\"\"\"a", "a \\", "a # b \\",
        ] {
            assert_eq!(ini_value(spans), None, "{spans}");
        }
    }

    #[test]
    fn ini_keys_go_ini_reads_another_way_are_unchecked() {
        for line in [
            "\"a=b\" = c",
            "`a` = c",
            "= c",
            ": c",
            "- = c",
            "no delimiter",
        ] {
            assert_eq!(ini_line(line), None, "{line}");
        }
        assert_eq!(ini_line("a\"b = c"), Some(("a\"b", "c")));
        assert_eq!(ini_line("a : b = c"), Some(("a", "b = c")));
    }

    #[test]
    fn missing_mac_is_error() {
        let n = Node::Map(vec![Entry::Pair("version".into(), s("3.13.3"))]);
        assert!(Metadata::from_node(&n).is_err());
    }
}
