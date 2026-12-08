//! sops's per-value encryption: AES-256-GCM with a 32-byte IV.

use crate::Error;
use aes_gcm::AesGcm;
use aes_gcm::aead::consts::U32;
use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::Aes256;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

type Gcm = AesGcm<Aes256, U32>;

/// A file's 32-byte data key. Wiped from memory when dropped; never printed.
#[derive(Clone)]
pub struct DataKey(Zeroizing<[u8; 32]>);

impl DataKey {
    /// A new random key.
    pub fn generate() -> DataKey {
        let mut k = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut k[..]);
        DataKey(k)
    }

    /// A key from exactly 32 bytes.
    pub fn from_bytes(b: &[u8]) -> Result<DataKey, Error> {
        let arr: [u8; 32] = b
            .try_into()
            .map_err(|_| Error::Age(format!("a data key is 32 bytes, got {}", b.len())))?;
        Ok(DataKey(Zeroizing::new(arr)))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey(..)")
    }
}

/// The additional data for a value at `path`: its keys joined with `:`, plus `:`.
pub fn aad(path: &[String]) -> String {
    let mut s = path.join(":");
    s.push(':');
    s
}

/// Encrypts `plaintext` into sops's `ENC[AES256_GCM,…]` form.
pub fn encrypt_value(key: &DataKey, plaintext: &[u8], aad: &str, type_tag: &str) -> String {
    let mut iv = [0u8; 32];
    OsRng.fill_bytes(&mut iv);
    let gcm = Gcm::new(GenericArray::from_slice(key.as_bytes()));
    let sealed = gcm
        .encrypt(
            GenericArray::from_slice(&iv),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .expect("AES-GCM encryption of an in-memory buffer can't fail");
    let (data, tag) = sealed.split_at(sealed.len() - 16);
    format!(
        "ENC[AES256_GCM,data:{},iv:{},tag:{},type:{}]",
        B64.encode(data),
        B64.encode(iv),
        B64.encode(tag),
        type_tag
    )
}

/// Decrypts an `ENC[AES256_GCM,…]` string; returns the plaintext and its type.
/// `aad` names the value in errors (it's the value's path), never the value.
pub fn decrypt_value(
    key: &DataKey,
    enc: &str,
    aad: &str,
) -> Result<(Zeroizing<Vec<u8>>, String), Error> {
    let fail = || Error::Decrypt {
        path: aad.trim_end_matches(':').replace(':', "."),
    };
    let parts = parse_enc(enc).ok_or_else(fail)?;
    let mut sealed = B64.decode(parts.data).map_err(|_| fail())?;
    let iv = B64.decode(parts.iv).map_err(|_| fail())?;
    let tag = B64.decode(parts.tag).map_err(|_| fail())?;
    if iv.len() != 32 || tag.len() != 16 {
        return Err(fail());
    }
    sealed.extend_from_slice(&tag);
    let gcm = Gcm::new(GenericArray::from_slice(key.as_bytes()));
    let plain = gcm
        .decrypt(
            GenericArray::from_slice(&iv),
            Payload {
                msg: &sealed,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| fail())?;
    Ok((Zeroizing::new(plain), parts.type_tag.to_string()))
}

/// Whether `s` looks like an encrypted sops value.
pub fn is_enc(s: &str) -> bool {
    s.starts_with("ENC[AES256_GCM,") && s.ends_with(']')
}

struct EncParts<'a> {
    data: &'a str,
    iv: &'a str,
    tag: &'a str,
    type_tag: &'a str,
}

fn parse_enc(s: &str) -> Option<EncParts<'_>> {
    let inner = s.strip_prefix("ENC[AES256_GCM,")?.strip_suffix(']')?;
    let (mut data, mut iv, mut tag, mut type_tag) = (None, None, None, None);
    for field in inner.split(',') {
        let (k, v) = field.split_once(':')?;
        match k {
            "data" => data = Some(v),
            "iv" => iv = Some(v),
            "tag" => tag = Some(v),
            "type" => type_tag = Some(v),
            _ => return None,
        }
    }
    Some(EncParts {
        data: data?,
        iv: iv?,
        tag: tag?,
        type_tag: type_tag?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let k = DataKey::generate();
        let enc = encrypt_value(&k, b"s3cr3t", "db:password:", "str");
        let (pt, ty) = decrypt_value(&k, &enc, "db:password:").unwrap();
        assert_eq!(&pt[..], b"s3cr3t");
        assert_eq!(ty, "str");
    }

    #[test]
    fn wrong_aad_fails() {
        let k = DataKey::generate();
        let enc = encrypt_value(&k, b"s3cr3t", "db:password:", "str");
        assert!(matches!(
            decrypt_value(&k, &enc, "db:user:"),
            Err(Error::Decrypt { .. })
        ));
    }

    #[test]
    fn format() {
        let k = DataKey::generate();
        let enc = encrypt_value(&k, b"s3cr3t", "a:", "str");
        let re = regex::Regex::new(
            r"^ENC\[AES256_GCM,data:[A-Za-z0-9+/=]+,iv:[A-Za-z0-9+/=]{44},tag:[A-Za-z0-9+/=]{24},type:str\]$",
        )
        .unwrap();
        assert!(re.is_match(&enc), "{enc}");
        assert!(is_enc(&enc));
        assert!(!is_enc("plain"));
    }

    #[test]
    fn aad_root_and_nested() {
        assert_eq!(aad(&[]), ":");
        assert_eq!(aad(&["a".to_string(), "b".to_string()]), "a:b:");
    }

    #[test]
    fn debug_hides_key() {
        let k = DataKey::from_bytes(&[7u8; 32]).unwrap();
        assert_eq!(format!("{k:?}"), "DataKey(..)");
    }

    #[test]
    fn from_bytes_wrong_length() {
        assert!(DataKey::from_bytes(&[0u8; 31]).is_err());
    }

    #[test]
    fn malformed_enc_is_error() {
        let k = DataKey::generate();
        assert!(decrypt_value(&k, "ENC[AES256_GCM,data:xx]", "a:").is_err());
    }
}
