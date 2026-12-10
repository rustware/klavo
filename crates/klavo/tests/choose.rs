mod common;

use common::fake_agent::{FakeAgent, fixture_key, seeded_key};
use klavo::Error;
use klavo::agent::{Agent, AgentKey, AgentKind, wire};
use klavo::config::Person;
use klavo::key::{Choice, FoundKey, Salt, choose, derive, verify};

fn key(k: &ssh_key::PrivateKey) -> AgentKey {
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: k.comment().into(),
    }
}

fn found(agent: usize, k: &ssh_key::PrivateKey) -> FoundKey {
    FoundKey { agent, key: key(k) }
}

fn person(name: &str, k: &ssh_key::PrivateKey) -> Person {
    Person {
        salt: Some(Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap()),
        name: name.into(),
        ssh: key(k).public_line(),
        age: "age10l6l8dxldvvvrmgnx72j4f8jz97x2u98rwp6dhes68zr4wh60cvqapy3qs".into(),
        proof: None,
    }
}

fn rsa() -> FoundKey {
    let mut blob = Vec::new();
    wire::put_string(&mut blob, b"ssh-rsa");
    wire::put_string(&mut blob, &[1, 0, 1]);
    wire::put_string(&mut blob, &[0xc3; 129]);
    FoundKey {
        agent: 0,
        key: AgentKey {
            blob,
            comment: String::new(),
        },
    }
}

#[test]
fn choose_listed() {
    let people = [person("ana", &seeded_key(1))];
    let c = choose(
        &[found(0, &seeded_key(9)), found(0, &seeded_key(1))],
        &people,
        None,
    )
    .unwrap();
    assert!(matches!(c, Choice::Listed { ref person, .. } if person == "ana"));
}

#[test]
fn choose_only_key() {
    let c = choose(&[found(0, &seeded_key(1))], &[], None).unwrap();
    assert!(matches!(c, Choice::Unlisted(_)));
}

#[test]
fn choose_pick() {
    let c = choose(
        &[found(0, &seeded_key(1)), found(1, &seeded_key(2))],
        &[],
        None,
    )
    .unwrap();
    assert!(matches!(c, Choice::Pick(ref keys) if keys.len() == 2));
}

#[test]
fn choose_none() {
    assert!(matches!(
        choose(&[rsa()], &[], None).unwrap(),
        Choice::NoKeys
    ));
}

#[test]
fn same_key_two_agents_once() {
    let c = choose(
        &[found(0, &seeded_key(1)), found(1, &seeded_key(1))],
        &[],
        None,
    )
    .unwrap();
    assert!(matches!(c, Choice::Unlisted(FoundKey { agent: 0, .. })));
}

#[test]
fn two_people_refused() {
    let people = [person("ana", &seeded_key(1)), person("ben", &seeded_key(2))];
    let r = choose(
        &[found(0, &seeded_key(2)), found(1, &seeded_key(1))],
        &people,
        None,
    );
    match r {
        Err(Error::KeysOfSeveralPeople { names }) => assert_eq!(names, ["ana", "ben"]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn preferred_missing() {
    let r = choose(&[found(0, &seeded_key(1))], &[], Some("SHA256:nope"));
    assert!(matches!(r, Err(Error::KeyNotFound { .. })));
}

#[test]
fn preferred_wins_over_pick() {
    let two = found(1, &seeded_key(2));
    let fp = two.key.fingerprint();
    let c = choose(&[found(0, &seeded_key(1)), two.clone()], &[], Some(&fp)).unwrap();
    assert!(matches!(c, Choice::Unlisted(ref k) if *k == two));
}

#[test]
fn verify_mismatch() {
    let mut a = Agent::new(
        AgentKind::EnvSocket,
        "t".into(),
        Box::new(FakeAgent::new(vec![fixture_key()])),
    );
    let salt = Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap();
    let derived = derive(&mut a, &key(&fixture_key()), &salt).unwrap();
    let mut ana = person("ana", &fixture_key());
    verify(&ana, &derived).unwrap();
    ana.age = age::x25519::Identity::generate().to_public().to_string();
    assert!(
        matches!(verify(&ana, &derived), Err(Error::KeyMismatch { ref name }) if name == "ana")
    );
}
