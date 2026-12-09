mod common;

use age::secrecy::ExposeSecret;
use age::x25519::Identity;
use common::fake_agent::{FakeAgent, fixture_key};
use klavo::Error;
use klavo::agent::wire;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::key::{
    check_deterministic, derive, identity_from_signature, sign_proof, signed_data, verify_proof,
};
use sha2::{Digest, Sha256};

const SIG_HEX: &str = "e743af7cb3874fda6404257467555c39e136d57b879dabb299e4ebce29523d072dd77ce3490f690835f581406c68d871b5ddb1a0e86f4f125789f311e49b7e05";
const RECIPIENT: &str = "age1sj79jep4d8n7wkgvu7j0rxyc7x7xad8dwqztux9y4esk9458adws0vmxnw";
const SECRET: &str = "AGE-SECRET-KEY-1QZ2JU4GXT35GWV03PW9AT66D8YN9QE7SXU7XN4F65RH89JNH82CS8AZZ44";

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
    let digest = Sha256::digest(signed_data());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "83962cb99f46a389c552137b348fa1facae231ce2272dea035804e1c925e0dd2"
    );
}

#[test]
fn test_vector() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]));
    let key = fixture_agent_key();
    let blob = a.sign(&key, &signed_data()).unwrap();
    assert!(blob.ends_with(&sig_bytes()));
    let d = derive(&mut a, &key).unwrap();
    assert_eq!(d.recipient, RECIPIENT);
    assert_eq!(d.identity.to_string().expose_secret(), SECRET);
    assert_eq!(d.ssh, key.public_line());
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
    let one = derive(&mut a, &key).unwrap();
    let two = derive(&mut a, &key).unwrap();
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
        derive(&mut a, &rsa),
        Err(Error::NotEd25519 { .. })
    ));
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn cancelled_prompt() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]).refuse_signing());
    assert!(matches!(
        derive(&mut a, &fixture_agent_key()),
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
            derive(&mut a, &fixture_agent_key()),
            Err(Error::BadSignature { .. })
        ));
    }
}

#[test]
fn nondeterministic_agent_detected() {
    let key = fixture_agent_key();
    let mut odd = agent(FakeAgent::new(vec![fixture_key()]).nondeterministic());
    assert!(matches!(
        check_deterministic(&mut odd, &key),
        Err(Error::NotDeterministic { .. })
    ));
    let mut good = agent(FakeAgent::new(vec![fixture_key()]));
    check_deterministic(&mut good, &key).unwrap();
}

#[test]
fn debug_hides_secret() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]));
    let d = derive(&mut a, &fixture_agent_key()).unwrap();
    let shown = format!("{d:?}");
    assert!(!shown.contains("AGE-SECRET-KEY"));
    assert!(shown.contains(RECIPIENT));
}

#[test]
fn wellformed_but_invalid_signature_refused() {
    let mut a = agent(FakeAgent::new(vec![]).reply_with(sign_reply(b"ssh-ed25519", &[7; 64])));
    assert!(matches!(
        derive(&mut a, &fixture_agent_key()),
        Err(Error::BadSignature { .. })
    ));
}

#[test]
fn derive_checked_signs_twice() {
    let fake = FakeAgent::new(vec![fixture_key()]);
    let calls = fake.calls.clone();
    let mut a = agent(fake);
    let key = fixture_agent_key();
    let d = klavo::key::derive_checked(&mut a, &key).unwrap();
    assert_eq!(calls.lock().unwrap().sign, 2);
    assert_eq!(d.recipient, RECIPIENT);
    assert_eq!(d.identity.to_string().expose_secret(), SECRET);
}

#[test]
fn derive_checked_refuses_nondeterministic_agent() {
    let mut odd = agent(FakeAgent::new(vec![fixture_key()]).nondeterministic());
    assert!(matches!(
        klavo::key::derive_checked(&mut odd, &fixture_agent_key()),
        Err(Error::NotDeterministic { .. })
    ));
}

/// The agent's proof is the OpenSSH signature `ssh-keygen -Y sign -n
/// klavo.dev/age-binding` makes of the binding message, as one line of
/// base64, and it says nothing about the derivation's signature.
#[test]
fn proof_is_an_sshsig_of_the_age_key() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]));
    let key = fixture_agent_key();
    let proof = sign_proof(&mut a, &key, RECIPIENT).unwrap();
    assert_eq!(proof, common::fake_agent::proof(&fixture_key(), RECIPIENT));
    assert!(!proof.contains(['\n', ' ']), "{proof}");
    assert!(proof.starts_with("U1NIU0lH"), "{proof}");
    let ssh = key.public_line();
    assert!(verify_proof(&ssh, RECIPIENT, &proof));
    let other = Identity::generate().to_public().to_string();
    assert!(!verify_proof(&ssh, &other, &proof));
    let other_ssh = AgentKey {
        blob: common::fake_agent::seeded_key(4)
            .public_key()
            .to_bytes()
            .unwrap(),
        comment: String::new(),
    }
    .public_line();
    assert!(!verify_proof(&other_ssh, RECIPIENT, &proof));
    assert!(!verify_proof(&ssh, RECIPIENT, ""));
    assert!(!verify_proof(&ssh, RECIPIENT, "not base64"));
    // The derivation signs something else.
    let sig = sig_bytes();
    let blob = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &proof).unwrap();
    assert!(
        !blob.windows(64).any(|w| w == sig),
        "the proof holds the derivation signature"
    );
}
