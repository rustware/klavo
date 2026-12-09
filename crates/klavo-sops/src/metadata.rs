//! The `sops` block of a file.

use crate::stores::{Format, dotenv, json, yaml};
use crate::tree::{Entry, Node, Scalar};
use crate::{Error, Rules};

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
    pub lastmodified: String,
    /// The encrypted MAC, `ENC[…]`.
    pub mac: String,
    pub rules: Rules,
    pub version: String,
    /// Names of non-empty key sections other than age (kms, pgp, …). In an
    /// INI file, every non-empty field Klavo doesn't know is one.
    pub non_age: Vec<String>,
    /// Entries Klavo doesn't interpret.
    pub extra: Vec<(String, Node)>,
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
            Format::Yaml => yaml::parse(text)?.1,
            Format::Json => json::parse(text)?.1,
            Format::Dotenv => dotenv::parse(text)?.1,
            Format::Binary => json::parse(text).ok().and_then(|(_, meta)| meta),
            Format::Ini => return ini(text),
        };
        Metadata::from_node(&node.ok_or(Error::NoMetadata)?)
    }

    /// Reads a `sops` block.
    pub fn from_node(node: &Node) -> Result<Metadata, Error> {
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
            extra,
        })
    }

    /// Whether only age recipients hold the data key: no other kind of key
    /// is listed, and no section Klavo doesn't know holds anything, since it
    /// may be a kind of key a newer sops reads.
    pub fn age_only(&self) -> bool {
        let holds_something = |node: &Node| match node {
            Node::Map(entries) | Node::List(entries) => !entries.is_empty(),
            Node::Scalar(_) => false,
        };
        self.non_age.is_empty() && !self.extra.iter().any(|(_, value)| holds_something(value))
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

/// What stands in [`Metadata::non_age`] for an INI file that sops may read
/// differently than Klavo: a value spanning lines, or a header Klavo can't
/// place.
const UNCLEAR_INI: &str = "an INI construct sops reads differently";

/// The `[sops]` section of an INI file, where sops flattens the metadata into
/// keys such as `age__list_0__map_recipient` and `encrypted_regex`.
///
/// It is read the way sops reads it: only a section named exactly `sops`
/// holds the metadata, a key ends at the first `=` or `:`, names match in
/// any letter case, and the last of a repeated key counts. A key for another
/// kind of key counts if any copy of it holds something, so an empty copy
/// can't hide one. A file with a value that may span lines (`"""` or a
/// trailing `\`), or a `sops` header with more on its line, isn't age-only.
fn ini(text: &str) -> Result<Metadata, Error> {
    let mut found = false;
    let mut in_sops = false;
    let mut unclear = false;
    // Every copy of every key, in order.
    let mut copies: Vec<(String, &str)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.ends_with('\\') {
            unclear = true;
        }
        if line.starts_with('[') {
            let name = line.rfind(']').map(|end| &line[1..end]);
            in_sops = name.is_some_and(|name| name.trim() == "sops");
            if in_sops && line != "[sops]" {
                unclear = true;
            }
            found |= in_sops;
            continue;
        }
        if line.starts_with(['#', ';']) {
            continue;
        }
        let Some(at) = line.find(['=', ':']) else {
            continue;
        };
        let raw = line[at + 1..].trim();
        if raw.starts_with("\"\"\"") {
            unclear = true;
        }
        if in_sops {
            copies.push((line[..at].trim().to_ascii_lowercase(), unquote(raw)));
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
    if unclear {
        non_age.push(UNCLEAR_INI.to_string());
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
    let age = stanzas
        .into_iter()
        .filter_map(|(_, recipient, enc)| {
            Some(AgeStanza {
                recipient: recipient?.to_string(),
                // The key's lines are joined with a literal `\n`.
                enc: enc?.replace("\\n", "\n"),
            })
        })
        .collect();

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
        extra: Vec::new(),
    })
}

/// An INI value without the quotes sops's INI writer adds around values that
/// hold `#`, `;` or a backtick: `` `…` `` or `"""…"""`.
fn unquote(value: &str) -> &str {
    for quote in ["\"\"\"", "`"] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|v| v.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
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
    let mut out = Vec::new();
    for item in items {
        let Entry::Item(Node::Map(fields)) = item else {
            continue;
        };
        let (mut recipient, mut enc) = (None, None);
        for f in fields {
            if let Entry::Pair(k, v) = f {
                match k.as_str() {
                    "recipient" => recipient = scalar_text(v),
                    "enc" => enc = scalar_text(v),
                    _ => {}
                }
            }
        }
        if let (Some(recipient), Some(enc)) = (recipient, enc) {
            out.push(AgeStanza { recipient, enc });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{Entry, Node, Scalar};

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
    fn ini_values_are_unquoted() {
        assert_eq!(unquote("`a#b`"), "a#b");
        assert_eq!(unquote("\"\"\"a`b\"\"\""), "a`b");
        assert_eq!(unquote("plain"), "plain");
        assert_eq!(unquote("`"), "`");
    }

    #[test]
    fn missing_mac_is_error() {
        let n = Node::Map(vec![Entry::Pair("version".into(), s("3.13.3"))]);
        assert!(Metadata::from_node(&n).is_err());
    }
}
