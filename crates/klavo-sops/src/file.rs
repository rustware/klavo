//! Whole files: a plain document, or a SOPS file with its metadata.

use crate::stores::{Format, dotenv, json, yaml};
use crate::{Error, Metadata, Node};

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
