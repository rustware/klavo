//! Read and write [SOPS](https://github.com/getsops/sops) files encrypted for
//! [age](https://age-encryption.org) recipients, compatible with `sops` itself.

pub mod cipher;
mod error;
pub mod rules;
pub mod tree;

pub use cipher::DataKey;
pub use error::Error;
pub use rules::Rules;
pub use tree::{Comment, Entry, Node, Scalar};
