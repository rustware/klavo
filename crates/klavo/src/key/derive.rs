//! Klavo's key derivation (version 1). The agent signs a fixed message in
//! OpenSSH's signature format (PROTOCOL.sshsig, as `ssh-keygen -Y sign -n
//! klavo`); HKDF-SHA256 turns the 64-byte Ed25519 signature into the 32
//! bytes of an age X25519 identity. Ed25519 signatures are deterministic, so
//! the same SSH key gives the same age key through any agent.

use crate::Error;
use crate::agent::wire::{self, Reader};
use crate::agent::{Agent, AgentKey};
use sha2::{Digest, Sha256, Sha512};
use signature::Verifier;
use std::str::FromStr;
use zeroize::Zeroizing;

/// The sshsig namespace.
pub const NAMESPACE: &str = "klavo";
/// The message that is signed.
pub const MESSAGE: &[u8] = b"klavo age key v1";
/// HKDF's info string.
pub const HKDF_INFO: &[u8] = b"klavo age key v1";

/// A person's age key, derived from their SSH key.
pub struct DerivedKey {
    pub identity: age::x25519::Identity,
    /// The age public key (`age1…`).
    pub recipient: String,
    /// The SSH public key it came from (`ssh-ed25519 AAAA…`).
    pub ssh: String,
}

impl std::fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedKey")
            .field("recipient", &self.recipient)
            .field("ssh", &self.ssh)
            .finish_non_exhaustive()
    }
}

/// The bytes the agent signs: PROTOCOL.sshsig "signed data" for
/// [`NAMESPACE`] and [`MESSAGE`], hashed with SHA-512.
pub fn signed_data() -> Vec<u8> {
    let mut out = b"SSHSIG".to_vec();
    wire::put_string(&mut out, NAMESPACE.as_bytes());
    wire::put_string(&mut out, b"");
    wire::put_string(&mut out, b"sha512");
    wire::put_string(&mut out, &Sha512::digest(MESSAGE));
    out
}

/// The age identity for an Ed25519 signature of [`signed_data`].
pub fn identity_from_signature(sig: &[u8; 64]) -> age::x25519::Identity {
    let hk = hkdf::Hkdf::<Sha256>::new(None, sig);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO, okm.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    let hrp = bech32::Hrp::parse("age-secret-key-").expect("a valid bech32 prefix");
    let encoded = Zeroizing::new(
        bech32::encode::<bech32::Bech32>(hrp, okm.as_ref())
            .expect("32 bytes fit in bech32")
            .to_uppercase(),
    );
    age::x25519::Identity::from_str(&encoded).expect("a well-formed age identity")
}

/// The 64 signature bytes from the agent's reply, checked against the key:
/// a reply that isn't a valid signature by `key` would derive someone else's
/// (or nobody's) age key.
fn ed25519_signature(
    agent: &Agent,
    key: &AgentKey,
    blob: &[u8],
) -> Result<Zeroizing<[u8; 64]>, Error> {
    let bad = || Error::BadSignature {
        location: agent.location().to_string(),
    };
    let mut r = Reader::new(blob);
    let alg = r.string().map_err(|_| bad())?;
    let sig = r.string().map_err(|_| bad())?;
    if alg != b"ssh-ed25519" || sig.len() != 64 || !r.is_empty() {
        return Err(bad());
    }
    let public = ssh_key::PublicKey::from_bytes(&key.blob).map_err(|_| bad())?;
    let signature =
        ssh_key::Signature::new(ssh_key::Algorithm::Ed25519, sig.to_vec()).map_err(|_| bad())?;
    public
        .key_data()
        .verify(&signed_data(), &signature)
        .map_err(|_| bad())?;
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(sig);
    Ok(out)
}

fn sign_once(agent: &mut Agent, key: &AgentKey) -> Result<Zeroizing<[u8; 64]>, Error> {
    if !key.is_ed25519() {
        return Err(Error::NotEd25519 {
            fingerprint: key.fingerprint(),
        });
    }
    let blob = Zeroizing::new(agent.sign(key, &signed_data())?);
    ed25519_signature(agent, key, &blob)
}

fn derived_from(key: &AgentKey, sig: &[u8; 64]) -> DerivedKey {
    let identity = identity_from_signature(sig);
    let recipient = identity.to_public().to_string();
    DerivedKey {
        identity,
        recipient,
        ssh: key.public_line(),
    }
}

/// Asks the agent for the signature (one approval) and derives the age key.
pub fn derive(agent: &mut Agent, key: &AgentKey) -> Result<DerivedKey, Error> {
    let sig = sign_once(agent, key)?;
    Ok(derived_from(key, &sig))
}

/// Like [`derive`], but signs twice (two approvals) and refuses an agent
/// whose signatures differ. The key comes from the first signature.
pub fn derive_checked(agent: &mut Agent, key: &AgentKey) -> Result<DerivedKey, Error> {
    let one = sign_once(agent, key)?;
    let two = sign_once(agent, key)?;
    if *one != *two {
        return Err(Error::NotDeterministic {
            fingerprint: key.fingerprint(),
        });
    }
    Ok(derived_from(key, &one))
}

/// Signs twice and compares: an agent whose signatures differ can't hold an
/// age key.
pub fn check_deterministic(agent: &mut Agent, key: &AgentKey) -> Result<(), Error> {
    let one = sign_once(agent, key)?;
    let two = sign_once(agent, key)?;
    if *one == *two {
        Ok(())
    } else {
        Err(Error::NotDeterministic {
            fingerprint: key.fingerprint(),
        })
    }
}
