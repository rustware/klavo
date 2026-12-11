//! The files `sops` reads and writes: their metadata, and plaintext
//! documents read and written the way `sops` does, comments included.
//! Encryption is left to `sops`.

mod error;
mod file;
mod metadata;
mod rules;
pub(crate) mod stores;
mod timestamp;
mod tree;

pub use error::Error;
pub use file::{PlainDoc, SopsFile};
pub use metadata::{AgeStanza, Metadata};
pub(crate) use rules::CompiledRules;
pub use rules::Rules;
pub use stores::Format;
pub use tree::{Comment, Entry, Node, Scalar};
