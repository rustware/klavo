mod common;

use age::secrecy::ExposeSecret;
use age::x25519::Identity;
use common::fake_agent::{FakeAgent, fixture_key};
use klavo::Error;
use klavo::agent::wire;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::key::{
    HKDF_INFO, Salt, check_deterministic, derive, identity_from_signature, sign_proof, signed_data,
    verify_proof,
};
use sha2::{Digest, Sha256};

/// The salt of the vectors below: bytes 0 to 15.
const SALT: &str = "AAECAwQFBgcICQoLDA0ODw";

/// The Ed25519 signature in the output of OpenSSH's
///
/// ```text
/// printf 'klavo age key v2\nAAECAwQFBgcICQoLDA0ODw' \
///   | ssh-keygen -Y sign -f <a mode-600 copy of crates/klavo/tests/fixtures/test-ed25519> -n klavo.dev/age-key
/// ```
///
/// (the last 64 bytes of the armored blob), in hex.
const SIG_HEX: &str = "48974f829c80bd342d5de3a1cd749379fe82144711479771da622ed8dfcb6fc21c8f4c23e6680c523bcabfb7e2b3d099051f3248a02303775f12b62d62763f0a";
/// HKDF-SHA256 of that signature (empty salt, info `klavo age key v2`), as
/// an age identity, and its public key (`age-keygen -y` agrees).
const RECIPIENT: &str = "age16yuzxfkhtr57fs78xgen8y2ymw522lufmf4374pe9mn9lzpwsdfshumhda";
const SECRET: &str = "AGE-SECRET-KEY-14WDPYAKUV9CLA4ZVAY390FQMFPXNQFSVMX4UHF5FYTJDG26H3N4SUU5UCL";

fn salt() -> Salt {
    Salt::parse(SALT).unwrap()
}

fn agent(fake: FakeAgent) -> Agent {
    Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(fake))
}

fn fixture_agent_key() -> AgentKey {
    let k = fixture_key();
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: k.comment().into(),
    }
}

fn sig_bytes() -> [u8; 64] {
    let v: Vec<u8> = (0..64)
        .map(|i| u8::from_str_radix(&SIG_HEX[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

#[test]
fn signed_data_matches_sshsig() {
    // SHA-256 of `SSHSIG`, the namespace `klavo.dev/age-key`, no reserved data,
    // `sha512`, and the SHA-512 of `klavo age key v2\n<salt>`, each as an
    // SSH string: the bytes `ssh-keygen -Y sign` signs.
    let digest = Sha256::digest(signed_data(&salt()));
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "ee48889447f1e87d432078068077e81009bfb15d0b2b631c1b1f00474076667c"
    );
}

#[test]
fn test_vector() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]));
    let key = fixture_agent_key();
    let blob = a.sign(&key, &signed_data(&salt())).unwrap();
    assert!(blob.ends_with(&sig_bytes()));
    let d = derive(&mut a, &key, &salt()).unwrap();
    assert_eq!(d.recipient, RECIPIENT);
    assert_eq!(d.identity.to_string().expose_secret(), SECRET);
    assert_eq!(d.ssh, key.public_line());
    assert_eq!(d.salt, salt());
}

#[test]
fn different_salts_give_different_keys() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]));
    let key = fixture_agent_key();
    let one = derive(&mut a, &key, &salt()).unwrap();
    let other = derive(&mut a, &key, &Salt::generate()).unwrap();
    assert_ne!(one.recipient, other.recipient);
    let again = derive(&mut a, &key, &salt()).unwrap();
    assert_eq!(one.recipient, again.recipient);
}

#[test]
fn hkdf_info_is_v2() {
    assert_eq!(HKDF_INFO, b"klavo age key v2");
}

#[test]
fn hkdf_step() {
    let id = identity_from_signature(&sig_bytes());
    assert_eq!(id.to_string().expose_secret(), SECRET);
    assert_eq!(id.to_public().to_string(), RECIPIENT);
}

#[test]
fn same_key_same_identity_twice() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]));
    let key = fixture_agent_key();
    let one = derive(&mut a, &key, &salt()).unwrap();
    let two = derive(&mut a, &key, &salt()).unwrap();
    assert_eq!(one.recipient, two.recipient);
}

#[test]
fn non_ed25519_refused() {
    let fake = FakeAgent::new(vec![fixture_key()]);
    let calls = fake.calls.clone();
    let mut a = agent(fake);
    let mut blob = Vec::new();
    wire::put_string(&mut blob, b"ssh-rsa");
    wire::put_string(&mut blob, &[1, 0, 1]);
    wire::put_string(&mut blob, &[0xc3; 129]);
    let rsa = AgentKey {
        blob,
        comment: String::new(),
    };
    assert!(matches!(
        derive(&mut a, &rsa, &salt()),
        Err(Error::NotEd25519 { .. })
    ));
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn cancelled_prompt() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]).refuse_signing());
    assert!(matches!(
        derive(&mut a, &fixture_agent_key(), &salt()),
        Err(Error::SignRefused { .. })
    ));
}

fn sign_reply(alg: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    wire::put_string(&mut inner, alg);
    wire::put_string(&mut inner, sig);
    let mut out = vec![wire::SIGN_RESPONSE];
    wire::put_string(&mut out, &inner);
    out
}

#[test]
fn malformed_signature() {
    for reply in [
        sign_reply(b"ssh-rsa", &[7; 64]),
        sign_reply(b"ssh-ed25519", &[7; 63]),
    ] {
        let mut a = agent(FakeAgent::new(vec![]).reply_with(reply));
        assert!(matches!(
            derive(&mut a, &fixture_agent_key(), &salt()),
            Err(Error::BadSignature { .. })
        ));
    }
}

#[test]
fn nondeterministic_agent_detected() {
    let key = fixture_agent_key();
    let mut odd = agent(FakeAgent::new(vec![fixture_key()]).nondeterministic());
    assert!(matches!(
        check_deterministic(&mut odd, &key, &salt()),
        Err(Error::NotDeterministic { .. })
    ));
    let mut good = agent(FakeAgent::new(vec![fixture_key()]));
    check_deterministic(&mut good, &key, &salt()).unwrap();
}

#[test]
fn debug_hides_secret() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]));
    let d = derive(&mut a, &fixture_agent_key(), &salt()).unwrap();
    let shown = format!("{d:?}");
    assert!(!shown.contains("AGE-SECRET-KEY"));
    assert!(shown.contains(RECIPIENT));
}

#[test]
fn wellformed_but_invalid_signature_refused() {
    let mut a = agent(FakeAgent::new(vec![]).reply_with(sign_reply(b"ssh-ed25519", &[7; 64])));
    assert!(matches!(
        derive(&mut a, &fixture_agent_key(), &salt()),
        Err(Error::BadSignature { .. })
    ));
}

#[test]
fn derive_checked_signs_twice() {
    let fake = FakeAgent::new(vec![fixture_key()]);
    let calls = fake.calls.clone();
    let mut a = agent(fake);
    let key = fixture_agent_key();
    let d = klavo::key::derive_checked(&mut a, &key, &salt()).unwrap();
    assert_eq!(calls.lock().unwrap().sign, 2);
    assert_eq!(d.recipient, RECIPIENT);
    assert_eq!(d.identity.to_string().expose_secret(), SECRET);
}

#[test]
fn derive_checked_refuses_nondeterministic_agent() {
    let mut odd = agent(FakeAgent::new(vec![fixture_key()]).nondeterministic());
    assert!(matches!(
        klavo::key::derive_checked(&mut odd, &fixture_agent_key(), &salt()),
        Err(Error::NotDeterministic { .. })
    ));
}

/// The proof of the fixture key for [`RECIPIENT`] and [`SALT`], from
/// OpenSSH's
///
/// ```text
/// printf 'klavo age key binding v2\nage16yuzxfkhtr57fs78xgen8y2ymw522lufmf4374pe9mn9lzpwsdfshumhda\nAAECAwQFBgcICQoLDA0ODw' \
///   | ssh-keygen -Y sign -n klavo.dev/age-binding -f <a mode-600 copy of crates/klavo/tests/fixtures/test-ed25519>
/// ```
///
/// (the armored signature without its first and last lines, on one line).
const PROOF: &str = "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgTkUgtG4Xnd8nnIF3gM3tyJdfDg5PajxHHF+kH1uM4kwAAAAVa2xhdm8uZGV2L2FnZS1iaW5kaW5nAAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5AAAAQNpzjR68JufMHfusZLbQw5Taqunp4U9v/y4oqhKDe2/4bbxvsz5ZQyNEfpe0af5mNtn260twv+r35/KYdE3OeAw=";

/// The agent's proof is the OpenSSH signature `ssh-keygen -Y sign -n
/// klavo.dev/age-binding` makes of the binding message, which names the
/// age key and the salt, as one line of base64, and it says nothing about
/// the derivation's signature.
#[test]
fn proof_is_an_sshsig_of_the_age_key() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]));
    let key = fixture_agent_key();
    let proof = sign_proof(&mut a, &key, RECIPIENT, &salt()).unwrap();
    assert_eq!(proof, PROOF);
    assert_eq!(
        proof,
        common::fake_agent::proof(&fixture_key(), RECIPIENT, &salt())
    );
    assert!(!proof.contains(['\n', ' ']), "{proof}");
    assert!(proof.starts_with("U1NIU0lH"), "{proof}");
    let ssh = key.public_line();
    assert!(verify_proof(&ssh, RECIPIENT, &salt(), &proof));
    let other = Identity::generate().to_public().to_string();
    assert!(!verify_proof(&ssh, &other, &salt(), &proof));
    // A proof over another salt doesn't verify.
    assert!(!verify_proof(&ssh, RECIPIENT, &Salt::generate(), &proof));
    let other_ssh = AgentKey {
        blob: common::fake_agent::seeded_key(4)
            .public_key()
            .to_bytes()
            .unwrap(),
        comment: String::new(),
    }
    .public_line();
    assert!(!verify_proof(&other_ssh, RECIPIENT, &salt(), &proof));
    assert!(!verify_proof(&ssh, RECIPIENT, &salt(), ""));
    assert!(!verify_proof(&ssh, RECIPIENT, &salt(), "not base64"));
    // The derivation signs something else.
    let sig = sig_bytes();
    let blob = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &proof).unwrap();
    assert!(
        !blob.windows(64).any(|w| w == sig),
        "the proof holds the derivation signature"
    );
}
