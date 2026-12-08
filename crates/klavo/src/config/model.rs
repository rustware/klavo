//! The `klavo:` section of `.sops.yaml`.

/// A person: their SSH public key and the age key derived from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub name: String,
    /// `ssh-ed25519 AAAA…`, without a comment.
    pub ssh: String,
    /// `age1…`
    pub age: String,
}
