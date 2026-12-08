//! YAML, read with comments kept in place and written the way sops writes it.

mod comments;
mod parse;

pub use parse::parse;
