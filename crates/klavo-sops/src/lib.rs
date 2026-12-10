//! Read [SOPS](https://github.com/getsops/sops) files' metadata and plaintext
//! documents, and edit YAML without losing comments. Encryption is left to
//! `sops`.

mod error;
mod file;
pub mod metadata;
pub mod rules;
pub mod stores;
mod timestamp;
pub mod tree;

pub use error::Error;
pub use file::{PlainDoc, SopsFile};
pub use metadata::{AgeStanza, Metadata};
pub use rules::Rules;
pub use stores::Format;
pub use tree::{Comment, Entry, Node, Scalar};
