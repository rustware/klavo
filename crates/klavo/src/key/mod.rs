//! People's age keys: derived from an SSH agent signature, chosen among the
//! agents' keys, or read from the environment.

mod choose;
mod derive;
mod env;

pub use choose::{Choice, FoundKey, choose, verify};

pub use derive::{
    DerivedKey, HKDF_INFO, MESSAGE, NAMESPACE, check_deterministic, derive, derive_checked,
    identity_from_signature, signed_data,
};
pub use env::{env_identities, user_config_dir};
