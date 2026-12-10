//! The random salt each person's entry carries.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore as _;
use rand::rngs::OsRng;

const BYTES: usize = 16;
const CHARS: usize = 22;

/// 16 random bytes as 22 characters of unpadded base64url.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Salt(String);

impl Salt {
    /// A new salt from the operating system's random source.
    pub fn generate() -> Salt {
        let mut bytes = [0u8; BYTES];
        OsRng.fill_bytes(&mut bytes);
        Salt(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// The salt `text` spells, if it is exactly the canonical text of 16
    /// bytes.
    pub fn parse(text: &str) -> Option<Salt> {
        if text.len() != CHARS {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
        (bytes.len() == BYTES && URL_SAFE_NO_PAD.encode(&bytes) == text)
            .then(|| Salt(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Salt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
