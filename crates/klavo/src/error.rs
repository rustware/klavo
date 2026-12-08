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
}
