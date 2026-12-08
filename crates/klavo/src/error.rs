//! Errors. None of them carries a secret value or a private key.

/// Everything that can go wrong in Klavo's library.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// Talking to an SSH agent failed.
    #[error("can't talk to the SSH agent at {location}: {source}")]
    AgentIo {
        location: String,
        #[source]
        source: std::io::Error,
    },
    /// The SSH agent answered something that isn't valid.
    #[error("the SSH agent at {location} sent an answer Klavo can't read: {reason}")]
    AgentProtocol { location: String, reason: String },
    /// The SSH agent declined to sign (often: the approval prompt was cancelled).
    #[error(
        "the SSH agent at {location} didn't sign: the approval was declined or the key isn't available"
    )]
    SignRefused { location: String },
    /// Only Ed25519 SSH keys can hold an age key.
    #[error("the SSH key {fingerprint} isn't an Ed25519 key; Klavo needs an Ed25519 key")]
    NotEd25519 { fingerprint: String },
    /// The agent's signature isn't an Ed25519 signature.
    #[error(
        "the SSH agent at {location} returned a signature that isn't a valid Ed25519 signature"
    )]
    BadSignature { location: String },
    /// Two signatures of the same message differ.
    #[error(
        "the SSH agent signs differently each time with {fingerprint}, so it can't hold a stable age key"
    )]
    NotDeterministic { fingerprint: String },
}
