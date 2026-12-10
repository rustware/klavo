mod common;

use common::fake_agent::{FakeAgent, seeded_key};
use klavo::Error;
use klavo::agent::discover::Unreachable;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::config::Person;
use klavo::key::{Salt, derive};
use klavo::prompt::{Answer, NoPrompt, Prompt, Scripted};
use klavo::unlock::Unlock;
use std::sync::{Arc, Mutex};

use common::fake_agent::Calls;

fn agent_key(k: &ssh_key::PrivateKey) -> AgentKey {
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: k.comment().into(),
    }
}

fn agent_with(keys: Vec<ssh_key::PrivateKey>) -> (Agent, Arc<Mutex<Calls>>) {
    let fake = FakeAgent::new(keys);
    let calls = fake.calls.clone();
    (
        Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(fake)),
        calls,
    )
}

fn test_salt() -> Salt {
    Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap()
}

fn listed(name: &str, k: &ssh_key::PrivateKey, age: &str) -> Person {
    Person {
        salt: Some(test_salt()),
        name: name.into(),
        ssh: agent_key(k).public_line(),
        age: age.into(),
        proof: None,
    }
}

fn recipient_of(k: &ssh_key::PrivateKey) -> String {
    let (mut a, _) = agent_with(vec![k.clone()]);
    derive(&mut a, &agent_key(k), &test_salt())
        .unwrap()
        .recipient
}

/// `name`, listed with key `k` and the age key it gives with the test salt.
fn ana_of(k: &ssh_key::PrivateKey) -> Person {
    listed("ana", k, &recipient_of(k))
}

fn env_id() -> age::x25519::Identity {
    age::x25519::Identity::generate()
}

#[test]
fn machine_mode_never_asks_agent() {
    let (a, calls) = agent_with(vec![seeded_key(1)]);
    let id = env_id();
    let want = id.to_public().to_string();
    let mut u = Unlock::new(vec![a], vec![], vec![id], true);
    let ids = u.identities(&[], None, &mut NoPrompt).unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].to_public().to_string(), want);
    let c = calls.lock().unwrap();
    assert_eq!((c.sign, c.list), (0, 0));
}

#[test]
fn one_signature_per_process() {
    let people = [ana_of(&seeded_key(1))];
    let (a, calls) = agent_with(vec![seeded_key(1)]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let first = u.identities(&people, None, &mut NoPrompt).unwrap();
    let second = u.identities(&people, None, &mut NoPrompt).unwrap();
    assert_eq!(calls.lock().unwrap().sign, 1);
    assert_eq!(
        first[0].to_public().to_string(),
        second[0].to_public().to_string()
    );
}

#[test]
fn derived_key_comes_before_environment_keys() {
    let (a, _) = agent_with(vec![seeded_key(1)]);
    let mut u = Unlock::new(vec![a], vec![], vec![env_id()], false);
    let ids = u
        .identities(&[ana_of(&seeded_key(1))], None, &mut NoPrompt)
        .unwrap();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0].to_public().to_string(), recipient_of(&seeded_key(1)));
}

#[test]
fn listed_key_mismatch_refused() {
    let k = seeded_key(1);
    let wrong = listed("ana", &k, &recipient_of(&seeded_key(2)));
    let (a, _) = agent_with(vec![k]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    assert!(matches!(
        u.identities(&[wrong], None, &mut NoPrompt),
        Err(Error::KeyMismatch { name }) if name == "ana"
    ));
}

#[test]
fn listed_key_names_you_without_signing() {
    let k = seeded_key(1);
    let ana = listed("ana", &k, &recipient_of(&k));
    let (a, calls) = agent_with(vec![seeded_key(2), k]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let me = u.me(&[ana], None, &mut NoPrompt).unwrap().unwrap();
    assert_eq!(me.name.as_deref(), Some("ana"));
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn me_is_none_in_machine_mode_and_without_ed25519_keys() {
    let (a, _) = agent_with(vec![seeded_key(1)]);
    let mut machine = Unlock::new(vec![a], vec![], vec![], true);
    assert!(machine.me(&[], None, &mut NoPrompt).unwrap().is_none());
    let (empty, _) = agent_with(vec![]);
    let mut none = Unlock::new(vec![empty], vec![], vec![], false);
    assert!(none.me(&[], None, &mut NoPrompt).unwrap().is_none());
}

#[test]
fn pick_uses_prompt() {
    let (a, _) = agent_with(vec![seeded_key(1), seeded_key(2)]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let mut script = Scripted {
        answers: [Answer::Pick(1)].into(),
    };
    let me = u.me(&[], None, &mut script).unwrap().unwrap();
    assert_eq!(me.name, None);
    assert_eq!(me.key.key, agent_key(&seeded_key(2)));

    let mut refused = u.me(&[], None, &mut NoPrompt);
    assert!(matches!(
        refused,
        Err(Error::NeedsFlag { ref flag }) if flag == "--key"
    ));
    refused = u.me(
        &[],
        None,
        &mut Scripted {
            answers: [Answer::Pick(5)].into(),
        },
    );
    assert!(matches!(refused, Err(Error::NeedsFlag { .. })));
}

#[test]
fn identities_use_the_preferred_key() {
    let people = [
        ana_of(&seeded_key(1)),
        listed("ben", &seeded_key(2), &recipient_of(&seeded_key(2))),
    ];
    let (a, _) = agent_with(vec![seeded_key(1), seeded_key(2)]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    // Two people's keys: without a preference Klavo won't guess.
    assert!(matches!(
        u.identities(&people, None, &mut NoPrompt),
        Err(Error::KeysOfSeveralPeople { .. })
    ));
    let preferred = agent_key(&seeded_key(2)).fingerprint();
    let ids = u
        .identities(&people, Some(&preferred), &mut NoPrompt)
        .unwrap();
    assert_eq!(ids[0].to_public().to_string(), recipient_of(&seeded_key(2)));
}

#[test]
fn no_key_explains_unreachable() {
    let unreachable = Unreachable {
        kind: AgentKind::EnvSocket,
        location: "/run/agent\u{1b}[31m.sock".into(),
        reason: "permission denied".into(),
    };
    let mut u = Unlock::new(vec![], vec![unreachable], vec![], false);
    let Err(err) = u.identities(&[], None, &mut NoPrompt) else {
        panic!("expected an error");
    };
    assert!(matches!(err, Error::NoKey { .. }));
    let text = err.to_string();
    assert!(text.contains("enable its SSH agent, or set KLAVO_AGE_KEY"));
    assert!(text.contains("/run/agent\\u{1B}[31m.sock: permission denied"));
    assert!(!text.contains('\u{1b}'));
}

#[test]
fn no_prompt_refuses_everything() {
    let mut p = NoPrompt;
    assert!(!p.interactive());
    assert!(matches!(p.pick_key(&[]), Err(Error::NeedsFlag { .. })));
    assert!(matches!(p.confirm("ok?"), Err(Error::NeedsFlag { ref flag }) if flag == "--yes"));
    assert!(matches!(p.secret("value"), Err(Error::NeedsValue)));
}

#[test]
fn scripted_answers_in_order() {
    let mut p = Scripted {
        answers: [Answer::Yes, Answer::No, Answer::Secret("s3".into())].into(),
    };
    assert!(p.interactive());
    assert!(p.confirm("a").unwrap());
    assert!(!p.confirm("b").unwrap());
    assert_eq!(p.secret("c").unwrap().as_str(), "s3");
    assert!(p.confirm("d").is_err());
}

#[test]
fn keys_lists_every_key_without_signing() {
    let (a, calls) = agent_with(vec![seeded_key(1), seeded_key(2)]);
    let (b, _) = agent_with(vec![seeded_key(3)]);
    let mut u = Unlock::new(vec![a, b], vec![], vec![], false);
    let keys = u.keys().unwrap();
    assert_eq!(keys.len(), 3);
    assert_eq!(keys[2].agent, 1);
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn derive_twice_with_different_keys_is_refused() {
    let (a, calls) = agent_with(vec![seeded_key(1), seeded_key(2)]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let keys = u.keys().unwrap();
    let me = |i: usize| klavo::unlock::Me {
        name: None,
        key: keys[i].clone(),
    };
    let salt = test_salt();
    let first = u
        .derive(&me(0), &salt, &[], false)
        .unwrap()
        .recipient
        .clone();
    assert_eq!(
        first,
        u.derive(&me(0), &salt, &[], false).unwrap().recipient
    );
    assert!(matches!(
        u.derive(&me(1), &salt, &[], false),
        Err(Error::DifferentKey)
    ));
    assert_eq!(calls.lock().unwrap().sign, 1);
}

/// sops's keys stand in when the agents can't say which key is yours, but
/// a key named with --key that no agent holds is still an error.
#[test]
fn sops_keys_stand_in_for_a_failing_agent_but_not_for_a_wrong_key() {
    let id = env_id();
    let want = id.to_public().to_string();
    let broken = FakeAgent::new(vec![seeded_key(1)]).reply_with(vec![klavo::agent::wire::FAILURE]);
    let a = Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(broken));
    let mut u = Unlock::new(vec![a], vec![], vec![id.clone()], false).with_sops_env(true);
    let ids = u.identities(&[], None, &mut NoPrompt).unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].to_public().to_string(), want);

    let (a, _) = agent_with(vec![seeded_key(1)]);
    let mut u = Unlock::new(vec![a], vec![], vec![id], false).with_sops_env(true);
    let found = u.identities(&[], Some("SHA256:nobody"), &mut NoPrompt);
    assert!(
        matches!(found, Err(Error::KeyNotFound { .. })),
        "{:?}",
        found.map(|ids| ids.len())
    );
}

#[test]
fn sign_notice_comes_before_each_signature() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let k = seeded_key(1);
    let (a, calls) = agent_with(vec![k.clone()]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let me = u.me(&[], None, &mut NoPrompt).unwrap().unwrap();
    let events: Rc<RefCell<Vec<String>>> = Rc::default();
    let log = events.clone();
    let seen = calls.clone();
    u.on_sign(Box::new(move |agent| {
        // The signature count at the time of the notice.
        let n = seen.lock().unwrap().sign;
        log.borrow_mut().push(format!("notice {agent} after {n}"));
    }));
    u.derive(&me, &test_salt(), &[], true).unwrap();
    assert_eq!(
        *events.borrow(),
        ["notice 0 after 0", "notice 0 after 1"],
        "one notice right before each of the two signatures"
    );
    u.derive(&me, &test_salt(), &[], true).unwrap();
    assert_eq!(events.borrow().len(), 2, "the cached key asks for nothing");
    let age = recipient_of(&k);
    u.proof(&me, &age).unwrap();
    assert_eq!(events.borrow().len(), 3);
    assert_eq!(calls.lock().unwrap().sign, 3);
}

#[test]
fn cache_is_per_salt() {
    let (a, calls) = agent_with(vec![seeded_key(1)]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let me = u.me(&[], None, &mut NoPrompt).unwrap().unwrap();
    let (one, other) = (test_salt(), Salt::generate());
    let first = u.derive(&me, &one, &[], false).unwrap();
    assert_eq!(first.salt, one);
    let first = first.recipient.clone();
    assert_eq!(u.derive(&me, &one, &[], false).unwrap().recipient, first);
    assert_eq!(calls.lock().unwrap().sign, 1);
    let second = u.derive(&me, &other, &[], false).unwrap();
    assert_eq!(second.salt, other);
    assert_ne!(second.recipient, first);
    assert_eq!(calls.lock().unwrap().sign, 2);
    // Each salt keeps its own result: the first one asks for nothing again.
    assert_eq!(u.derive(&me, &one, &[], false).unwrap().recipient, first);
    assert_eq!(u.derive(&me, &other, &[], false).unwrap().salt, other);
    assert_eq!(calls.lock().unwrap().sign, 2);
}

/// A derivation that fails keeps the SSH key the process uses: another
/// key is still refused afterwards.
#[test]
fn failed_derivation_keeps_the_key_of_the_process() {
    let fake = FakeAgent::new(vec![seeded_key(1), seeded_key(2)]).nondeterministic();
    let calls = fake.calls.clone();
    let a = Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(fake));
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let keys = u.keys().unwrap();
    let me = |i: usize| klavo::unlock::Me {
        name: None,
        key: keys[i].clone(),
    };
    let first = u
        .derive(&me(0), &test_salt(), &[], false)
        .unwrap()
        .recipient
        .clone();
    // Checked, with another salt: the second and third signatures differ.
    let other = Salt::generate();
    assert!(u.derive(&me(0), &other, &[], true).is_err());
    assert_eq!(calls.lock().unwrap().sign, 3);
    assert!(matches!(
        u.derive(&me(1), &test_salt(), &[], false),
        Err(Error::DifferentKey)
    ));
    assert_eq!(calls.lock().unwrap().sign, 3);
    // The key that was derived before the failure is still there.
    assert_eq!(
        u.derive(&me(0), &test_salt(), &[], false)
            .unwrap()
            .recipient,
        first
    );
    assert_eq!(calls.lock().unwrap().sign, 3);
}

#[test]
fn listed_without_salt_needs_onboard() {
    let k = seeded_key(1);
    let mut ana = ana_of(&k);
    ana.salt = None;
    let people = [ana];

    let (a, calls) = agent_with(vec![k.clone()]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let Err(err) = u.identities(&people, None, &mut NoPrompt) else {
        panic!("expected NoSalt");
    };
    assert!(
        matches!(&err, Error::NoSalt { name } if name == "ana"),
        "{err}"
    );
    assert_eq!(calls.lock().unwrap().sign, 0);

    let id = env_id();
    let want = id.to_public().to_string();
    let (a, calls) = agent_with(vec![k]);
    let mut u = Unlock::new(vec![a], vec![], vec![id], false);
    let ids = u.identities(&people, None, &mut NoPrompt).unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].to_public().to_string(), want);
    assert_eq!(calls.lock().unwrap().sign, 0);
}

/// An unlisted key has no salt here, so it unlocks nothing.
#[test]
fn unlisted_key_derives_nothing() {
    let (a, calls) = agent_with(vec![seeded_key(1)]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let Err(err) = u.identities(&[], None, &mut NoPrompt) else {
        panic!("expected NotListedHere");
    };
    assert!(matches!(err, Error::NotListedHere), "{err}");

    let id = env_id();
    let want = id.to_public().to_string();
    let (b, _) = agent_with(vec![seeded_key(1)]);
    let mut u = Unlock::new(vec![b], vec![], vec![id], false);
    let ids = u.identities(&[], None, &mut NoPrompt).unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].to_public().to_string(), want);
    assert_eq!(calls.lock().unwrap().sign, 0);
}

/// ana's age key with `salt`.
fn age_with(k: &ssh_key::PrivateKey, salt: &Salt) -> String {
    let (mut a, _) = agent_with(vec![k.clone()]);
    derive(&mut a, &agent_key(k), salt).unwrap().recipient
}

fn former(k: &ssh_key::PrivateKey, age: &str, salt: &Salt) -> klavo::git::FormerMember {
    klavo::git::FormerMember {
        name: "ana".into(),
        age: age.into(),
        ssh: Some(agent_key(k).public_line()),
        salt: Some(salt.clone()),
    }
}

/// Your previous age key is derived only for a file that lists it and not
/// your key now, and used only if its salt gives the age key listed with it.
#[test]
fn previous_key_only_for_a_file_that_needs_it() {
    let k = seeded_key(1);
    let (old, new) = (test_salt(), Salt::generate());
    let (old_age, new_age) = (age_with(&k, &old), age_with(&k, &new));
    let mut ana = listed("ana", &k, &new_age);
    ana.salt = Some(new.clone());
    let people = [ana];
    // git's history, newest first: ana now, then before.
    let history = [former(&k, &new_age, &new), former(&k, &old_age, &old)];
    let other = env_id().to_public().to_string();

    let (a, calls) = agent_with(vec![k.clone()]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let none = |u: &mut Unlock, recipients: &[String]| {
        u.previous_identity(&people, None, &history, recipients)
            .unwrap()
            .is_none()
    };
    // Lists your key now, or nothing of yours: nothing to derive.
    assert!(none(&mut u, &[new_age.clone(), old_age.clone()]));
    assert!(none(&mut u, std::slice::from_ref(&other)));
    assert!(none(&mut u, &[]));
    assert_eq!(calls.lock().unwrap().sign, 0);
    // Lists only your previous key.
    for _ in 0..2 {
        let id = u
            .previous_identity(&people, None, &history, &[old_age.clone(), other.clone()])
            .unwrap()
            .expect("the previous key");
        assert_eq!(id.to_public().to_string(), old_age);
    }
    assert_eq!(calls.lock().unwrap().sign, 1, "derived once");
    // Without history there is none.
    assert!(
        u.previous_identity(&people, None, &[], std::slice::from_ref(&old_age))
            .unwrap()
            .is_none()
    );

    // A salt edited into the previous entry gives another key: not used.
    let edited = [
        former(&k, &new_age, &new),
        former(&k, &old_age, &Salt::generate()),
    ];
    let (a, calls) = agent_with(vec![k.clone()]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    let found = u
        .previous_identity(&people, None, &edited, std::slice::from_ref(&old_age))
        .unwrap();
    assert!(found.is_none());
    assert_eq!(calls.lock().unwrap().sign, 1);

    // Someone else's previous entry is never yours.
    let bens = [klavo::git::FormerMember {
        name: "ben".into(),
        ..former(&seeded_key(2), &old_age, &old)
    }];
    let (a, calls) = agent_with(vec![k.clone()]);
    let mut u = Unlock::new(vec![a], vec![], vec![], false);
    assert!(
        u.previous_identity(&people, None, &bens, std::slice::from_ref(&old_age))
            .unwrap()
            .is_none()
    );
    // Nor in machine mode.
    let (a, _) = agent_with(vec![k]);
    let mut machine = Unlock::new(vec![a], vec![], vec![env_id()], true);
    assert!(
        machine
            .previous_identity(&people, None, &history, std::slice::from_ref(&old_age))
            .unwrap()
            .is_none()
    );
    assert_eq!(calls.lock().unwrap().sign, 0);
}
