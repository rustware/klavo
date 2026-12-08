//! People's age keys: derived from an SSH agent signature, chosen among the
//! agents' keys, or read from the environment.

mod derive;

pub use derive::{
    DerivedKey, HKDF_INFO, MESSAGE, NAMESPACE, check_deterministic, derive,
    identity_from_signature, signed_data,
};
