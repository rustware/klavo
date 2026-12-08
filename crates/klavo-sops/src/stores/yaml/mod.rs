//! YAML, read with comments kept in place and written the way sops writes it.

mod comments;
mod emit;
mod parse;

pub use emit::emit;
pub use parse::parse;
