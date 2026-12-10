//! People's age keys: derived from an SSH agent signature, chosen among the
//! agents' keys, or read from the environment.

mod choose;
mod derive;
mod env;
mod salt;

pub use choose::{Choice, FoundKey, choose, verify};

pub use derive::{
    DerivedKey, HKDF_INFO, MESSAGE_PREFIX, NAMESPACE, PROOF_NAMESPACE, check_deterministic, derive,
    derive_checked, derive_checked_with, identity_from_signature, sign_proof, signed_data,
    verify_proof,
};
pub use env::{env_identities, user_config_dir};
pub use salt::Salt;
