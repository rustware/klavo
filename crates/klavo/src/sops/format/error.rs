//! Errors. None of them carries a decrypted value.

/// Everything that can go wrong reading a SOPS file or a plaintext document.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// The file isn't valid in its format.
    #[error("line {line}: {message}")]
    Parse { line: usize, message: String },
    /// The document has no `sops` metadata.
    #[error("not a SOPS file: no `sops` metadata found")]
    NoMetadata,
    /// Something valid that Klavo doesn't handle.
    #[error("not supported: {0}")]
    Unsupported(String),
    /// The encryption rules contradict each other or don't compile.
    #[error("invalid encryption rules: {0}")]
    InvalidRules(String),
}
