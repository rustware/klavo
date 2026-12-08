//! Read and write [SOPS](https://github.com/getsops/sops) files encrypted for
//! [age](https://age-encryption.org) recipients, compatible with `sops` itself.

pub mod agekey;
pub mod cipher;
mod error;
mod file;
pub mod metadata;
pub mod rules;
pub mod stores;
mod timestamp;
pub mod tree;
pub mod walk;

pub use cipher::DataKey;
pub use error::Error;
pub use file::{PlainDoc, SopsFile};
pub use metadata::{AgeStanza, Metadata};
pub use rules::Rules;
pub use stores::Format;
pub use tree::{Comment, Entry, Node, Scalar};
