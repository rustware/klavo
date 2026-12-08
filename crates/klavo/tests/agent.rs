mod common;

use common::fake_agent::{FakeAgent, fixture_key, seeded_key};
use klavo::Error;
use klavo::agent::wire::{self, Reader};
use klavo::agent::{Agent, AgentKey, AgentKind};

fn agent(fake: FakeAgent) -> Agent {
    Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(fake))
}

#[test]
fn lists_keys_with_comments() {
    let mut a = agent(FakeAgent::new(vec![fixture_key(), seeded_key(2)]));
    let keys = a.keys().unwrap();
    assert_eq!(keys.len(), 2);
    let pubfile = std::fs::read_to_string(common::fixture("test-ed25519.pub")).unwrap();
    let expected: Vec<&str> = pubfile.split_whitespace().take(2).collect();
    assert_eq!(keys[0].public_line(), expected.join(" "));
    assert_eq!(
        keys[0].fingerprint(),
        "SHA256:OxlJdIW5Jush0iRS1W2J1/MizzdQ58w1fx4l6IAoTQo"
    );
    assert_eq!(keys[0].comment, "TEST ONLY - protects nothing");
    assert_eq!(keys[1].comment, "key-2");
    assert!(keys[0].is_ed25519());
}

#[test]
fn sign_returns_signature_blob() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]));
    let key = a.keys().unwrap().remove(0);
    let blob = a.sign(&key, b"hello").unwrap();
    let mut r = Reader::new(&blob);
    assert_eq!(r.string().unwrap(), b"ssh-ed25519");
    assert_eq!(r.string().unwrap().len(), 64);
    assert!(r.is_empty());
}

#[test]
fn refused_signature_is_sign_refused() {
    let mut a = agent(FakeAgent::new(vec![fixture_key()]).refuse_signing());
    let key = a.keys().unwrap().remove(0);
    assert!(matches!(a.sign(&key, b"x"), Err(Error::SignRefused { .. })));
}

#[test]
fn garbage_reply_is_protocol_error() {
    let mut a = agent(FakeAgent::new(vec![]).reply_with(vec![12, 0, 0]));
    assert!(matches!(a.keys(), Err(Error::AgentProtocol { .. })));
    let key = AgentKey {
        blob: vec![1, 2, 3],
        comment: String::new(),
    };
    assert!(matches!(
        a.sign(&key, b"x"),
        Err(Error::AgentProtocol { .. })
    ));
}

#[test]
fn non_ed25519_key_is_listed_but_flagged() {
    let mut blob = Vec::new();
    wire::put_string(&mut blob, b"ssh-rsa");
    wire::put_string(&mut blob, &[1, 0, 1]);
    wire::put_string(&mut blob, &[0xc3; 129]);
    let key = AgentKey {
        blob,
        comment: "rsa".into(),
    };
    assert!(!key.is_ed25519());
}
