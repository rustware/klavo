//! Whole files: a plain document, or a SOPS file with its metadata.

use crate::agekey::{unwrap_data_key, wrap_data_key};
use crate::cipher::{decrypt_value, encrypt_value};
use crate::stores::{Format, dotenv, json, yaml};
use crate::walk::{decrypt_tree, encrypt_tree};
use crate::{AgeStanza, DataKey, Error, Metadata, Node, Rules};
use time::format_description::well_known::Rfc3339;

/// The sops version Klavo writes into the files it encrypts.
const SOPS_VERSION: &str = "3.13.3";

/// A document in plaintext. Its `Debug` output leaves out the values.
#[derive(Clone, PartialEq)]
pub struct PlainDoc {
    pub format: Format,
    pub tree: Node,
}

impl PlainDoc {
    /// Reads a plaintext document. A file that's already encrypted is refused.
    pub fn parse(format: Format, src: &str) -> Result<PlainDoc, Error> {
        match parse(format, src)? {
            (tree, None) => Ok(PlainDoc { format, tree }),
            (_, Some(_)) => Err(Error::Unsupported(
                "this file is already encrypted with sops".into(),
            )),
        }
    }
}

impl std::fmt::Debug for PlainDoc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlainDoc")
            .field("format", &self.format)
            .field("tree", &format_args!(".."))
            .finish()
    }
}

/// An encrypted SOPS file.
#[derive(Clone, Debug, PartialEq)]
pub struct SopsFile {
    pub format: Format,
    pub tree: Node,
    pub metadata: Metadata,
}

impl SopsFile {
    /// Reads a SOPS file; [`Error::NoMetadata`] if it has no `sops` block.
    pub fn parse(format: Format, src: &str) -> Result<SopsFile, Error> {
        let (tree, metadata) = parse(format, src)?;
        let metadata = Metadata::from_node(&metadata.ok_or(Error::NoMetadata)?)?;
        Ok(SopsFile {
            format,
            tree,
            metadata,
        })
    }

    /// The age recipients holding the data key.
    pub fn recipients(&self) -> Vec<String> {
        self.metadata
            .age
            .iter()
            .map(|s| s.recipient.clone())
            .collect()
    }

    /// Decrypts the file and checks its MAC.
    pub fn decrypt(&self, identity: &age::x25519::Identity) -> Result<PlainDoc, Error> {
        let key = unwrap_data_key(&self.metadata.age, identity)?;
        let mut tree = self.tree.clone();
        let computed = decrypt_tree(&mut tree, &self.metadata.rules, &key)?;
        let (stored, _) = decrypt_value(&key, &self.metadata.mac, &self.metadata.lastmodified)
            .map_err(|_| Error::MacMismatch)?;
        if stored.as_slice() != computed.as_bytes() {
            return Err(Error::MacMismatch);
        }
        Ok(PlainDoc {
            format: self.format,
            tree,
        })
    }

    /// Encrypts a document with a new data key, new IVs and a new
    /// `lastmodified`. Used for new files, `set`, `edit`, and whenever a
    /// recipient is removed.
    pub fn encrypt(
        doc: &PlainDoc,
        rules: &Rules,
        recipients: &[String],
        now: time::OffsetDateTime,
    ) -> Result<SopsFile, Error> {
        rules.validate()?;
        if recipients.is_empty() {
            return Err(Error::Age(
                "a file needs at least one recipient to be encrypted for".into(),
            ));
        }
        let key = DataKey::generate();
        let mut tree = doc.tree.clone();
        let mac = encrypt_tree(&mut tree, rules, &key)?;
        let lastmodified = timestamp(now)?;
        let mac = encrypt_value(&key, mac.as_bytes(), &lastmodified, "str");
        Ok(SopsFile {
            format: doc.format,
            tree,
            metadata: Metadata {
                age: stanzas(&key, recipients, &[])?,
                lastmodified,
                mac,
                rules: rules.clone(),
                version: SOPS_VERSION.into(),
                non_age: Vec::new(),
                extra: Vec::new(),
            },
        })
    }

    /// The same file, with its data key encrypted for `recipients`: values,
    /// MAC and `lastmodified` stay as they are. Existing recipients keep their
    /// stanza. Removing a recipient this way is refused: they would still know
    /// the data key, so the file has to be encrypted anew ([`SopsFile::encrypt`]).
    pub fn rewrap(
        &self,
        identity: &age::x25519::Identity,
        recipients: &[String],
    ) -> Result<SopsFile, Error> {
        if let Some(gone) = self
            .metadata
            .age
            .iter()
            .find(|s| !recipients.contains(&s.recipient))
        {
            return Err(Error::Unsupported(format!(
                "removing `{}` needs a new data key: encrypt the file again instead",
                gone.recipient
            )));
        }
        let key = unwrap_data_key(&self.metadata.age, identity)?;
        let mut file = self.clone();
        file.metadata.age = stanzas(&key, recipients, &self.metadata.age)?;
        Ok(file)
    }
}

/// The document the way `sops decrypt` prints it.
impl std::fmt::Display for PlainDoc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&emit(self.format, &self.tree, None))
    }
}

/// The file the way sops writes it.
impl std::fmt::Display for SopsFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&emit(
            self.format,
            &self.tree,
            Some(&self.metadata.to_node()),
        ))
    }
}

fn parse(format: Format, src: &str) -> Result<(Node, Option<Node>), Error> {
    match format {
        Format::Yaml => yaml::parse(src),
        Format::Json => json::parse(src),
        Format::Dotenv => dotenv::parse(src),
        Format::Ini | Format::Binary => Err(Error::Unsupported(
            "only YAML, JSON and dotenv files can be read".into(),
        )),
    }
}

fn emit(format: Format, tree: &Node, metadata: Option<&Node>) -> String {
    match format {
        Format::Yaml => yaml::emit(tree, metadata),
        Format::Json => json::emit(tree, metadata),
        Format::Dotenv => dotenv::emit(tree, metadata),
        Format::Ini | Format::Binary => {
            unreachable!("INI and binary files are refused when parsed")
        }
    }
}

/// One stanza per recipient (duplicates once), reusing `existing` ones.
fn stanzas(
    key: &DataKey,
    recipients: &[String],
    existing: &[AgeStanza],
) -> Result<Vec<AgeStanza>, Error> {
    let mut out: Vec<AgeStanza> = Vec::with_capacity(recipients.len());
    for r in recipients {
        if out.iter().any(|s| &s.recipient == r) {
            continue;
        }
        let stanza = match existing.iter().find(|s| &s.recipient == r) {
            Some(s) => s.clone(),
            None => AgeStanza {
                recipient: r.clone(),
                enc: wrap_data_key(key, r)?,
            },
        };
        out.push(stanza);
    }
    Ok(out)
}

/// `now` as sops writes it: UTC, whole seconds, `Z`.
fn timestamp(now: time::OffsetDateTime) -> Result<String, Error> {
    now.to_offset(time::UtcOffset::UTC)
        .replace_nanosecond(0)
        .map_err(|e| Error::Unsupported(e.to_string()))?
        .format(&Rfc3339)
        .map_err(|e| Error::Unsupported(e.to_string()))
}
