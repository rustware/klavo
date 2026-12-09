//! A client for SSH agents (OpenSSH, 1Password, Bitwarden, Windows OpenSSH).

pub mod discover;
pub mod stream;
pub mod wire;

use crate::Error;
use wire::Reader;

/// Carries one request to an agent and brings back its answer. Messages are
/// bodies (type byte + payload), without the length prefix.
pub trait Transport: Send {
    fn round_trip(&mut self, request: &[u8]) -> std::io::Result<Vec<u8>>;
}

/// Where an agent was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentKind {
    /// The socket in `SSH_AUTH_SOCK`.
    EnvSocket,
    OnePassword,
    Bitwarden,
    /// Windows' OpenSSH pipe, which 1Password and Bitwarden also serve.
    WindowsPipe,
}

/// A connected SSH agent.
pub struct Agent {
    kind: AgentKind,
    location: String,
    transport: Box<dyn Transport>,
}

/// A public key an agent holds, with the agent's comment for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentKey {
    /// The key in SSH wire format.
    pub blob: Vec<u8>,
    /// The agent's comment. Untrusted text: escape before showing it.
    pub comment: String,
}

impl AgentKey {
    fn parsed(&self) -> Option<ssh_key::PublicKey> {
        ssh_key::PublicKey::from_bytes(&self.blob).ok()
    }

    /// Whether this is an Ed25519 key (the only kind that can hold an age key).
    pub fn is_ed25519(&self) -> bool {
        self.parsed()
            .is_some_and(|k| k.algorithm() == ssh_key::Algorithm::Ed25519)
    }

    /// The key as `ssh-ed25519 AAAA…`, without a comment.
    pub fn public_line(&self) -> String {
        match self.parsed().and_then(|k| k.to_openssh().ok()) {
            Some(line) => line,
            None => format!("unknown-key-type {}", self.blob.len()),
        }
    }

    /// The key's fingerprint as `ssh-keygen -l` prints it (`SHA256:…`).
    pub fn fingerprint(&self) -> String {
        use base64::Engine;
        use sha2::Digest;
        let digest = sha2::Sha256::digest(&self.blob);
        format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
        )
    }
}

impl Agent {
    pub fn new(kind: AgentKind, location: String, transport: Box<dyn Transport>) -> Agent {
        Agent {
            kind,
            location,
            transport,
        }
    }

    pub fn kind(&self) -> AgentKind {
        self.kind
    }

    pub fn location(&self) -> &str {
        &self.location
    }

    fn request(&mut self, body: &[u8]) -> Result<Vec<u8>, Error> {
        self.transport
            .round_trip(body)
            .map_err(|source| Error::AgentIo {
                location: self.location.clone(),
                source,
            })
    }

    fn protocol(&self, reason: &str) -> Error {
        Error::AgentProtocol {
            location: self.location.clone(),
            reason: reason.into(),
        }
    }

    /// The keys the agent holds, in its order.
    pub fn keys(&mut self) -> Result<Vec<AgentKey>, Error> {
        let reply = self.request(&[wire::REQUEST_IDENTITIES])?;
        let bad = |a: &Agent| a.protocol("the list of keys is malformed");
        let mut r = Reader::new(&reply);
        match r.u8().map_err(|_| bad(self))? {
            wire::IDENTITIES_ANSWER => {}
            wire::FAILURE => return Err(self.protocol("it refused to list its keys")),
            _ => return Err(self.protocol("unexpected answer to a list of keys")),
        }
        let count = r.u32().map_err(|_| bad(self))?;
        if count > wire::MAX_KEYS {
            return Err(self.protocol("it lists too many keys"));
        }
        let mut keys = Vec::new();
        for _ in 0..count {
            let blob = r.string().map_err(|_| bad(self))?.to_vec();
            let comment = r.string().map_err(|_| bad(self))?;
            keys.push(AgentKey {
                blob,
                comment: String::from_utf8_lossy(comment).into_owned(),
            });
        }
        if !r.is_empty() {
            return Err(bad(self));
        }
        Ok(keys)
    }

    /// Asks the agent to sign `data` with `key`. Returns the signature blob
    /// (algorithm name and signature, each an SSH `string`).
    pub fn sign(&mut self, key: &AgentKey, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut body = vec![wire::SIGN_REQUEST];
        wire::put_string(&mut body, &key.blob);
        wire::put_string(&mut body, data);
        wire::put_u32(&mut body, 0);
        let reply = self.request(&body)?;
        let bad = |a: &Agent| a.protocol("the signature answer is malformed");
        let mut r = Reader::new(&reply);
        match r.u8().map_err(|_| bad(self))? {
            wire::SIGN_RESPONSE => {}
            wire::FAILURE => {
                return Err(Error::SignRefused {
                    location: self.location.clone(),
                });
            }
            _ => return Err(self.protocol("unexpected answer to a signature request")),
        }
        let blob = r.string().map_err(|_| bad(self))?.to_vec();
        if !r.is_empty() {
            return Err(bad(self));
        }
        Ok(blob)
    }
}
