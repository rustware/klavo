//! Klavo's key derivation (version 2). The agent signs `klavo age key
//! v2\n<salt>` in OpenSSH's signature format (PROTOCOL.sshsig, as
//! `ssh-keygen -Y sign -n klavo.dev/age-key`), where the salt is the random one in the
//! person's entry in `.sops.yaml`; HKDF-SHA256 (no HKDF salt, info `klavo
//! age key v2`) turns the 64-byte Ed25519 signature into the 32 bytes of an
//! age X25519 identity. Ed25519 signatures are deterministic, so the same SSH
//! key and salt give the same age key through any agent. Another salt gives
//! another age key, so there is no one message whose signature unlocks a
//! person everywhere.
//!
//! A person's entry in `.sops.yaml` also carries a proof: their SSH key's
//! signature (as `ssh-keygen -Y sign -n klavo.dev/age-binding`) of a public
//! message that names their age key and their salt. Anyone can check it with the SSH key
//! listed next to it; it reveals nothing about the derivation's signature,
//! which signs another message in another namespace.

use super::Salt;
use crate::Error;
use crate::agent::wire::{self, Reader};
use crate::agent::{Agent, AgentKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256, Sha512};
use signature::Verifier;
use ssh_key::{HashAlg, LineEnding, SshSig};
use std::str::FromStr;
use zeroize::Zeroizing;

/// The sshsig namespace.
pub const NAMESPACE: &str = "klavo.dev/age-key";
/// What the signed message starts with; the salt follows.
pub const MESSAGE_PREFIX: &[u8] = b"klavo age key v2\n";
/// HKDF's info string.
pub const HKDF_INFO: &[u8] = b"klavo age key v2";
/// The sshsig namespace of a proof.
pub const PROOF_NAMESPACE: &str = "klavo.dev/age-binding";
/// What a proof signs, followed by the age key, a new line and the salt.
const PROOF_PREFIX: &str = "klavo age key binding v2\n";
/// OpenSSH's line width for an armored signature.
const ARMOR_WIDTH: usize = 70;

/// A person's age key, derived from their SSH key.
pub struct DerivedKey {
    pub identity: age::x25519::Identity,
    /// The age public key (`age1…`).
    pub recipient: String,
    /// The SSH public key it came from (`ssh-ed25519 AAAA…`).
    pub ssh: String,
    /// The salt in the signed message.
    pub salt: Salt,
}

impl std::fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedKey")
            .field("recipient", &self.recipient)
            .field("ssh", &self.ssh)
            .field("salt", &self.salt)
            .finish_non_exhaustive()
    }
}

/// The bytes the agent signs: PROTOCOL.sshsig "signed data" for
/// [`NAMESPACE`] and the message [`MESSAGE_PREFIX`] followed by `salt`,
/// hashed with SHA-512.
pub fn signed_data(salt: &Salt) -> Vec<u8> {
    let mut message = MESSAGE_PREFIX.to_vec();
    message.extend_from_slice(salt.as_str().as_bytes());
    let mut out = b"SSHSIG".to_vec();
    wire::put_string(&mut out, NAMESPACE.as_bytes());
    wire::put_string(&mut out, b"");
    wire::put_string(&mut out, b"sha512");
    wire::put_string(&mut out, &Sha512::digest(&message));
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

/// The 64 signature bytes from the agent's reply, checked against the key
/// and `data`: a reply that isn't a valid signature by `key` would derive
/// someone else's (or nobody's) age key.
fn ed25519_signature(
    agent: &Agent,
    key: &AgentKey,
    blob: &[u8],
    data: &[u8],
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
        .verify(data, &signature)
        .map_err(|_| bad())?;
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(sig);
    Ok(out)
}

/// Asks the agent to sign `data` (one approval).
fn sign_data(agent: &mut Agent, key: &AgentKey, data: &[u8]) -> Result<Zeroizing<[u8; 64]>, Error> {
    if !key.is_ed25519() {
        return Err(Error::NotEd25519 {
            fingerprint: key.fingerprint(),
        });
    }
    let blob = Zeroizing::new(agent.sign(key, data)?);
    ed25519_signature(agent, key, &blob, data)
}

fn sign_once(agent: &mut Agent, key: &AgentKey, salt: &Salt) -> Result<Zeroizing<[u8; 64]>, Error> {
    sign_data(agent, key, &signed_data(salt))
}

fn derived_from(key: &AgentKey, salt: &Salt, sig: &[u8; 64]) -> DerivedKey {
    let identity = identity_from_signature(sig);
    let recipient = identity.to_public().to_string();
    DerivedKey {
        identity,
        recipient,
        ssh: key.public_line(),
        salt: salt.clone(),
    }
}

/// Asks the agent for the signature of the message with `salt` (one
/// approval) and derives the age key.
pub fn derive(agent: &mut Agent, key: &AgentKey, salt: &Salt) -> Result<DerivedKey, Error> {
    let sig = sign_once(agent, key, salt)?;
    Ok(derived_from(key, salt, &sig))
}

/// Like [`derive`], but signs twice (two approvals) and refuses an agent
/// whose signatures differ. The key comes from the first signature.
pub fn derive_checked(agent: &mut Agent, key: &AgentKey, salt: &Salt) -> Result<DerivedKey, Error> {
    derive_checked_with(agent, key, salt, &mut || {})
}

/// [`derive_checked`], calling `before_sign` just before each request.
pub fn derive_checked_with(
    agent: &mut Agent,
    key: &AgentKey,
    salt: &Salt,
    before_sign: &mut dyn FnMut(),
) -> Result<DerivedKey, Error> {
    before_sign();
    let one = sign_once(agent, key, salt)?;
    before_sign();
    let two = sign_once(agent, key, salt)?;
    if *one != *two {
        return Err(Error::NotDeterministic {
            fingerprint: key.fingerprint(),
        });
    }
    Ok(derived_from(key, salt, &one))
}

/// Signs the message with `salt` twice and compares: an agent whose
/// signatures differ can't hold an age key.
pub fn check_deterministic(agent: &mut Agent, key: &AgentKey, salt: &Salt) -> Result<(), Error> {
    let one = sign_once(agent, key, salt)?;
    let two = sign_once(agent, key, salt)?;
    if *one == *two {
        Ok(())
    } else {
        Err(Error::NotDeterministic {
            fingerprint: key.fingerprint(),
        })
    }
}

/// The message a proof signs for `age` and `salt`: `klavo age key binding
/// v2`, the age key and the salt, each on its own line, with no new line at
/// the end.
fn proof_message(age: &str, salt: &Salt) -> Vec<u8> {
    format!("{PROOF_PREFIX}{age}\n{salt}").into_bytes()
}

/// The proof that `key` vouches for the age key `age` and the salt `salt`
/// it was derived with: the agent signs once (one approval). One line of
/// base64: the signature `ssh-keygen -Y sign` would armor.
pub fn sign_proof(
    agent: &mut Agent,
    key: &AgentKey,
    age: &str,
    salt: &Salt,
) -> Result<String, Error> {
    let location = agent.location().to_string();
    let bad = || Error::BadSignature {
        location: location.clone(),
    };
    let data = SshSig::signed_data(PROOF_NAMESPACE, HashAlg::Sha512, &proof_message(age, salt))
        .map_err(|_| bad())?;
    let sig = sign_data(agent, key, &data)?;
    let public = ssh_key::PublicKey::from_bytes(&key.blob).map_err(|_| bad())?;
    let signature =
        ssh_key::Signature::new(ssh_key::Algorithm::Ed25519, sig.to_vec()).map_err(|_| bad())?;
    let sshsig = SshSig::new(
        public.key_data().clone(),
        PROOF_NAMESPACE,
        HashAlg::Sha512,
        signature,
    )
    .map_err(|_| bad())?;
    let armored = sshsig.to_pem(LineEnding::LF).map_err(|_| bad())?;
    Ok(armored
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect())
}

/// Whether `proof` is the SSH key `ssh`'s (`ssh-ed25519 AAAA…`) proof for
/// the age key `age` and the salt `salt`.
pub fn verify_proof(ssh: &str, age: &str, salt: &Salt, proof: &str) -> bool {
    let Ok(public) = ssh_key::PublicKey::from_openssh(ssh) else {
        return false;
    };
    let Some(sshsig) = decode_proof(proof) else {
        return false;
    };
    public
        .verify(PROOF_NAMESPACE, &proof_message(age, salt), &sshsig)
        .is_ok()
}

/// The signature in a proof: strict base64, armored again for the parser.
fn decode_proof(proof: &str) -> Option<SshSig> {
    let bytes = STANDARD.decode(proof).ok()?;
    let canonical = STANDARD.encode(bytes);
    let lines: Vec<&str> = canonical
        .as_bytes()
        .chunks(ARMOR_WIDTH)
        .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
        .collect();
    let armored = format!(
        "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
        lines.join("\n")
    );
    SshSig::from_pem(armored).ok()
}
