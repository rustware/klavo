//! A file's data key, encrypted with age for each recipient.

use crate::{AgeStanza, DataKey, Error};
use std::io::{Read, Write};
use std::str::FromStr;
use zeroize::Zeroizing;

/// The data key, age-encrypted for `recipient` and ASCII-armored, as sops stores it:
/// with LF line endings, though the age crate writes CRLF on Windows.
pub fn wrap_data_key(key: &DataKey, recipient: &str) -> Result<String, Error> {
    let r = age::x25519::Recipient::from_str(recipient)
        .map_err(|e| Error::Age(format!("`{recipient}` isn't an age recipient: {e}")))?;
    let encryptor = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient))
        .map_err(|e| Error::Age(e.to_string()))?;
    let mut out = Vec::new();
    let armor = age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)
        .map_err(|e| Error::Age(e.to_string()))?;
    let mut w = encryptor
        .wrap_output(armor)
        .map_err(|e| Error::Age(e.to_string()))?;
    w.write_all(key.as_bytes())
        .map_err(|e| Error::Age(e.to_string()))?;
    w.finish()
        .and_then(|armor| armor.finish())
        .map_err(|e| Error::Age(e.to_string()))?;
    let armored = String::from_utf8(out).map_err(|e| Error::Age(e.to_string()))?;
    Ok(armored.replace("\r\n", "\n"))
}

/// The data key from whichever stanza `identity` can open.
pub fn unwrap_data_key(
    stanzas: &[AgeStanza],
    identity: &age::x25519::Identity,
) -> Result<DataKey, Error> {
    let me = identity.to_public().to_string();
    let mut ordered: Vec<&AgeStanza> = stanzas.iter().filter(|s| s.recipient == me).collect();
    ordered.extend(stanzas.iter().filter(|s| s.recipient != me));
    for stanza in ordered {
        if let Some(key) = try_unwrap(&stanza.enc, identity) {
            return Ok(key);
        }
    }
    Err(Error::NotARecipient)
}

fn try_unwrap(armored: &str, identity: &age::x25519::Identity) -> Option<DataKey> {
    let decryptor = age::Decryptor::new(age::armor::ArmoredReader::new(armored.as_bytes())).ok()?;
    let mut reader = decryptor
        .decrypt(std::iter::once(identity as &dyn age::Identity))
        .ok()?;
    let mut bytes = Zeroizing::new(Vec::new());
    reader.read_to_end(&mut bytes).ok()?;
    DataKey::from_bytes(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DataKey;
    use age::secrecy::ExposeSecret;

    #[test]
    fn wrap_unwrap() {
        let id = age::x25519::Identity::generate();
        let recipient = id.to_public().to_string();
        let k = DataKey::generate();
        let enc = wrap_data_key(&k, &recipient).unwrap();
        assert!(enc.starts_with("-----BEGIN AGE ENCRYPTED FILE-----\n"));
        assert!(
            !enc.contains('\r'),
            "sops writes LF line endings on every OS"
        );
        let back = unwrap_data_key(&[AgeStanza { recipient, enc }], &id).unwrap();
        assert_eq!(back.as_bytes(), k.as_bytes());
        let _ = id.to_string().expose_secret().len();
    }

    #[test]
    fn unwrap_wrong_identity() {
        let other = age::x25519::Identity::generate();
        let recipient = other.to_public().to_string();
        let enc = wrap_data_key(&DataKey::generate(), &recipient).unwrap();
        let me = age::x25519::Identity::generate();
        assert!(matches!(
            unwrap_data_key(&[AgeStanza { recipient, enc }], &me),
            Err(Error::NotARecipient)
        ));
    }

    #[test]
    fn bad_recipient() {
        assert!(matches!(
            wrap_data_key(&DataKey::generate(), "age1nope"),
            Err(Error::Age(_))
        ));
    }
}
