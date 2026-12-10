//! An SSH agent in the test process, speaking the real wire format.

use klavo::agent::Transport;
use klavo::agent::wire::{self, Reader};
use signature::Signer;
use ssh_key::PrivateKey;
use ssh_key::private::Ed25519Keypair;
use std::sync::{Arc, Mutex};

/// What the agent saw, shared with the test.
#[derive(Default)]
pub struct Calls {
    pub sign: usize,
    pub list: usize,
}

pub struct FakeAgent {
    keys: Vec<PrivateKey>,
    refuse: bool,
    nondeterministic: bool,
    reply: Option<Vec<u8>>,
    pub calls: Arc<Mutex<Calls>>,
}

impl FakeAgent {
    pub fn new(keys: Vec<PrivateKey>) -> FakeAgent {
        FakeAgent {
            keys,
            refuse: false,
            nondeterministic: false,
            reply: None,
            calls: Arc::default(),
        }
    }

    pub fn refuse_signing(mut self) -> FakeAgent {
        self.refuse = true;
        self
    }

    /// Signs every second request with a different nonce: still a valid
    /// signature, but not the same bytes (like a randomized signer).
    pub fn nondeterministic(mut self) -> FakeAgent {
        self.nondeterministic = true;
        self
    }

    /// Answers every request with these bytes.
    pub fn reply_with(mut self, bytes: Vec<u8>) -> FakeAgent {
        self.reply = Some(bytes);
        self
    }

    fn answer(&mut self, request: &[u8]) -> Vec<u8> {
        if let Some(reply) = &self.reply {
            return reply.clone();
        }
        let mut r = Reader::new(request);
        let mut out = Vec::new();
        match r.u8() {
            Ok(wire::REQUEST_IDENTITIES) => {
                self.calls.lock().unwrap().list += 1;
                out.push(wire::IDENTITIES_ANSWER);
                wire::put_u32(&mut out, self.keys.len() as u32);
                for k in &self.keys {
                    wire::put_string(&mut out, &k.public_key().to_bytes().unwrap());
                    wire::put_string(&mut out, k.comment().as_bytes());
                }
            }
            Ok(wire::SIGN_REQUEST) => {
                let blob = r.string().unwrap().to_vec();
                let data = r.string().unwrap().to_vec();
                let n = {
                    let mut calls = self.calls.lock().unwrap();
                    calls.sign += 1;
                    calls.sign
                };
                let key = self
                    .keys
                    .iter()
                    .find(|k| k.public_key().to_bytes().unwrap() == blob);
                match key {
                    Some(key) if !self.refuse => {
                        let sig: ssh_key::Signature = key.try_sign(&data).unwrap();
                        let raw = if self.nondeterministic && n % 2 == 0 {
                            other_nonce_signature(key, &data)
                        } else {
                            sig.as_bytes().to_vec()
                        };
                        let mut blob = Vec::new();
                        wire::put_string(&mut blob, sig.algorithm().as_str().as_bytes());
                        wire::put_string(&mut blob, &raw);
                        out.push(wire::SIGN_RESPONSE);
                        wire::put_string(&mut out, &blob);
                    }
                    _ => out.push(wire::FAILURE),
                }
            }
            _ => out.push(wire::FAILURE),
        }
        out
    }
}

impl Transport for FakeAgent {
    fn round_trip(&mut self, request: &[u8]) -> std::io::Result<Vec<u8>> {
        Ok(self.answer(request))
    }
}

/// The committed test-only key.
pub fn fixture_key() -> PrivateKey {
    let text = std::fs::read_to_string(super::fixture("test-ed25519")).unwrap();
    PrivateKey::from_openssh(text).unwrap()
}

/// An Ed25519 key from `[seed; 32]`, commented `key-<seed>`.
pub fn seeded_key(seed: u8) -> PrivateKey {
    let kp = Ed25519Keypair::from_seed(&[seed; 32]);
    PrivateKey::new(kp.into(), format!("key-{seed}")).unwrap()
}

/// The proof Klavo lists with a person: `key`'s SSH signature (sshsig,
/// namespace `klavo.dev/age-binding`, SHA-512) of `klavo age key binding
/// v2\n<age>\n<salt>`, as the base64 of the signature on one line.
pub fn proof(key: &PrivateKey, age: &str, salt: &klavo::key::Salt) -> String {
    let msg = format!("klavo age key binding v2\n{age}\n{salt}");
    let sig = ssh_key::SshSig::sign(
        key,
        "klavo.dev/age-binding",
        ssh_key::HashAlg::Sha512,
        msg.as_bytes(),
    )
    .unwrap();
    sig.to_pem(ssh_key::LineEnding::LF)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect()
}

/// A valid Ed25519 signature of `data` by `key` whose nonce differs from the
/// deterministic one.
fn other_nonce_signature(key: &PrivateKey, data: &[u8]) -> Vec<u8> {
    use ed25519_dalek::hazmat::{ExpandedSecretKey, raw_sign};
    let pair = key.key_data().ed25519().unwrap();
    let seed = pair.private.to_bytes();
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut esk = ExpandedSecretKey::from(&seed);
    esk.hash_prefix[0] ^= 1;
    raw_sign::<sha2::Sha512>(&esk, data, &signing.verifying_key())
        .to_bytes()
        .to_vec()
}
