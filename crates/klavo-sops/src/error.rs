//! Errors. None of them carries a decrypted value.

/// Everything that can go wrong reading, decrypting or writing a SOPS file.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// The file isn't valid in its format.
    #[error("line {line}: {message}")]
    Parse { line: usize, message: String },
    /// The file's values don't match its MAC: it was changed outside sops/Klavo.
    #[error("the file's values don't match its checksum (MAC): it was changed by hand or damaged")]
    MacMismatch,
    /// A value couldn't be decrypted (wrong key, moved or damaged value).
    #[error("the value at `{path}` can't be decrypted: it was damaged or moved from another key")]
    Decrypt { path: String },
    /// None of the file's age recipients is the given identity.
    #[error("this file isn't encrypted for your key")]
    NotARecipient,
    /// The document has no `sops` metadata.
    #[error("not a SOPS file: no `sops` metadata found")]
    NoMetadata,
    /// Something valid that Klavo doesn't handle.
    #[error("not supported: {0}")]
    Unsupported(String),
    /// age failed.
    #[error("age: {0}")]
    Age(String),
    /// The encryption rules contradict each other or don't compile.
    #[error("invalid encryption rules: {0}")]
    InvalidRules(String),
}
