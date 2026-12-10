//! The official `sops` binary: finding it, or downloading and verifying it
//! once; and reading the files it writes.

mod engine;
pub mod format;
mod install;
pub mod pin;

pub use engine::{AgeKeys, LazySops, Sops, SopsFailure, resolve, type_name};
pub use install::{Source, from_override, install, installed_path, klavo_home};
pub use pin::Pin;

// Public only so the integration tests can reach them.
#[doc(hidden)]
pub use install::{install_with_body_timeout, install_with_cap};
