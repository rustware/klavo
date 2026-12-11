mod common;

use age::x25519::Identity;
use common::fake_agent::{Calls, FakeAgent, proof, seeded_key};
use common::repo::TempRepo;
use common::secrets::{
    decrypt, encrypt_for_keys, encrypt_with_kms, sops_binary, sops_yaml, try_decrypt,
};
use klavo::Error;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::config::{Group, Klavo, Machine, Person, SopsYaml};
use klavo::files::FileState;
use klavo::key::{Salt, derive};
use klavo::ops::{self, Access, Ctx, MemberKind, RulesChange, SyncPlan};
use klavo::prompt::NoPrompt;
#[cfg(unix)]
use klavo::sops::Sops;
use klavo::sops::format::{Format, Metadata, PlainDoc, Rules};
use klavo::sops::{LazySops, SopsFailure};
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;
use std::cell::Cell;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

type Spy = Arc<Mutex<Calls>>;

fn agent_key(k: &ssh_key::PrivateKey) -> AgentKey {
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: k.comment().into(),
    }
}

fn agent_with(keys: Vec<ssh_key::PrivateKey>) -> (Agent, Spy) {
    let fake = FakeAgent::new(keys);
    let calls = fake.calls.clone();
    (
        Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(fake)),
        calls,
    )
}

/// A person whose age key is the one their SSH key (seed) derives.
fn person(name: &str, seed: u8) -> (Person, Identity) {
    person_salted(name, seed, &Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap())
}

/// Like [`person`], with `salt` in the entry.
fn person_salted(name: &str, seed: u8, salt: &Salt) -> (Person, Identity) {
    let key = seeded_key(seed);
    let (mut a, _) = agent_with(vec![key.clone()]);
    let derived = derive(&mut a, &agent_key(&key), salt).unwrap();
    let person = Person {
        salt: Some(salt.clone()),
        name: name.into(),
        proof: Some(proof(&key, &derived.recipient, &derived.salt)),
        ssh: derived.ssh,
        age: derived.recipient,
    };
    (person, derived.identity)
}

fn fingerprint(seed: u8) -> String {
    agent_key(&seeded_key(seed)).fingerprint()
}

fn pub_of(id: &Identity) -> String {
    id.to_public().to_string()
}

/// ana (key 1) and ben (key 2), the machine ci, and a stranger nobody
/// lists. `secrets/staging/**` belongs to `staging`, `secrets/prod/**` to
/// `prod` (ana only).
struct Fx {
    repo: TempRepo,
    ana: Person,
    ana_id: Identity,
    ben: Person,
    ben_id: Identity,
    ci: Identity,
    stranger: Identity,
}

impl Fx {
    fn new(members: &[&str]) -> Fx {
        let (ana, ana_id) = person("ana", 1);
        let (ben, ben_id) = person("ben", 2);
        let fx = Fx {
            repo: TempRepo::new(),
            ana,
            ana_id,
            ben,
            ben_id,
            ci: Identity::generate(),
            stranger: Identity::generate(),
        };
        fx.set_members(members, &[]);
        fx
    }

    fn klavo(&self, members: &[&str]) -> Klavo {
        let mut k = Klavo::new();
        k.add_person(self.ana.clone()).unwrap();
        k.add_person(self.ben.clone()).unwrap();
        k.add_machine(Machine {
            name: "ci".into(),
            age: pub_of(&self.ci),
        })
        .unwrap();
        k.add_group(Group {
            name: "staging".into(),
            paths: vec!["secrets/staging/**".into()],
            members: members.iter().map(|m| m.to_string()).collect(),
        })
        .unwrap();
        k.add_group(Group {
            name: "prod".into(),
            paths: vec!["secrets/prod/**".into()],
            members: vec!["ana".into()],
        })
        .unwrap();
        k
    }

    /// Writes `.sops.yaml` with `members` in staging and commits everything.
    fn set_members(&self, members: &[&str], unmanaged: &[&str]) {
        self.write_config(members, unmanaged);
        self.commit("config");
    }

    fn write_config(&self, members: &[&str], unmanaged: &[&str]) {
        self.repo
            .write(".sops.yaml", &sops_yaml(&self.klavo(members), unmanaged));
    }

    fn commit(&self, message: &str) {
        self.repo.git(&["add", "-A"]);
        self.repo.git(&["commit", "-m", message]);
    }

    fn key_of(&self, who: &str) -> String {
        match who {
            "ana" => self.ana.age.clone(),
            "ben" => self.ben.age.clone(),
            "ci" => pub_of(&self.ci),
            "stranger" => pub_of(&self.stranger),
            other => panic!("nobody named {other}"),
        }
    }

    /// `src` encrypted for `who` with `rules`.
    fn secret_with(&self, path: &str, src: &str, rules: &Rules, who: &[&str]) {
        let keys: Vec<String> = who.iter().map(|w| self.key_of(w)).collect();
        self.repo
            .write(path, &encrypt_for_keys(Format::Yaml, src, rules, &keys));
    }

    fn secret(&self, path: &str, who: &[&str]) {
        self.secret_with(path, SRC, &Rules::sops_default(), who);
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.repo.path().join(path)).unwrap()
    }

    /// The file's sops metadata, read without decrypting.
    fn meta(&self, path: &str) -> Metadata {
        Metadata::read(
            Format::from_path(std::path::Path::new(path)),
            &self.read(path),
        )
        .unwrap()
    }

    /// The file's age recipients, in file order.
    fn recipients(&self, path: &str) -> Vec<String> {
        self.meta(path)
            .age
            .into_iter()
            .map(|s| s.recipient)
            .collect()
    }

    /// The file's content, as the real `sops` decrypts it with `id`.
    fn decrypted(&self, path: &str, id: &Identity) -> String {
        decrypt(&self.repo.path().join(path), id)
    }

    /// The YAML file at `path`, decrypted with `id` and parsed.
    fn plain_as(&self, path: &str, id: &Identity) -> PlainDoc {
        PlainDoc::parse(Format::Yaml, &self.decrypted(path, id)).unwrap()
    }

    /// Whether `sops` says `id` isn't one of the file's recipients.
    fn locked_out(&self, path: &str, id: &Identity) -> bool {
        matches!(
            try_decrypt(&self.repo.path().join(path), id),
            Err(SopsFailure::NotARecipient)
        )
    }

    fn head(&self) -> String {
        self.repo.git(&["rev-parse", "HEAD"]).trim().into()
    }

    fn branch(&self) -> String {
        self.repo.git(&["branch", "--show-current"]).trim().into()
    }
}

const SRC: &str = "db:\n    password: hunter2\n    user: app\ntoken: abc123\n";

fn plain() -> PlainDoc {
    PlainDoc::parse(Format::Yaml, SRC).unwrap()
}

fn unlock_as(seed: u8) -> (Unlock, Spy) {
    let (a, calls) = agent_with(vec![seeded_key(seed)]);
    (Unlock::new(vec![a], vec![], vec![], false), calls)
}

fn run<T>(
    repo: &TempRepo,
    unlock: &mut Unlock,
    f: impl FnOnce(&mut Ctx) -> Result<T, Error>,
) -> Result<T, Error> {
    run_key(repo, unlock, None, f)
}

fn run_key<T>(
    repo: &TempRepo,
    unlock: &mut Unlock,
    key: Option<&str>,
    f: impl FnOnce(&mut Ctx) -> Result<T, Error>,
) -> Result<T, Error> {
    run_full(repo, unlock, key, &mut LazySops::ready(common::sops()), f)
}

/// Like [`run`], with the given `sops`.
fn run_with<T>(
    repo: &TempRepo,
    unlock: &mut Unlock,
    sops: &mut LazySops,
    f: impl FnOnce(&mut Ctx) -> Result<T, Error>,
) -> Result<T, Error> {
    run_full(repo, unlock, None, sops, f)
}

fn run_full<T>(
    repo: &TempRepo,
    unlock: &mut Unlock,
    key: Option<&str>,
    sops: &mut LazySops,
    f: impl FnOnce(&mut Ctx) -> Result<T, Error>,
) -> Result<T, Error> {
    let ws = Workspace::find(repo.path()).unwrap();
    let mut prompt = NoPrompt;
    let mut ctx = Ctx {
        ws: &ws,
        unlock,
        prompt: &mut prompt,
        key,
        now: time::OffsetDateTime::UNIX_EPOCH,
        sops,
    };
    f(&mut ctx)
}

/// The real `sops`, counting how often it is asked for.
fn counted(asked: &Cell<u32>) -> LazySops<'_> {
    LazySops::new(Box::new(move || {
        asked.set(asked.get() + 1);
        Ok(common::sops())
    }))
}

/// The plan for a sync that commits.
fn plan(fx: &Fx, unlock: &mut Unlock) -> SyncPlan {
    run(&fx.repo, unlock, |ctx| ops::plan(ctx, false)).unwrap()
}

/// Every line of a file's text that holds an `ENC[…]` value, in order.
fn enc_lines(text: &str) -> Vec<&str> {
    text.lines().filter(|l| l.contains("ENC[")).collect()
}

/// Every `ENC[…]` string in a file's text, in order.
fn enc_strings(text: &str) -> Vec<String> {
    text.split("ENC[")
        .skip(1)
        .map(|rest| format!("ENC[{}]", rest.split(']').next().unwrap()))
        .collect()
}

#[test]
fn status_counts() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.write_config(&["ana", "ci"], &["^legacy/"]);
    fx.secret("secrets/staging/ok.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/short.yaml", &["ana"]);
    fx.secret("legacy/old.yaml", &["stranger"]);
    fx.commit("files");

    let (mut unlock, calls) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.needs_attention());
    assert_eq!(status.files.len(), 3);
    assert_eq!(status.unmanaged_rules, 1);
    assert!(!status.machine);
    assert_eq!(
        status.me.as_ref().and_then(|m| m.name.as_deref()),
        Some("ana")
    );
    assert_eq!(status.klavo.people.len(), 2);
    let state = |p: &str| {
        status
            .files
            .iter()
            .find(|f| f.path == p)
            .map(|f| f.state.clone())
            .unwrap()
    };
    assert_eq!(state("secrets/staging/ok.yaml"), FileState::UpToDate);
    assert_eq!(state("legacy/old.yaml"), FileState::NotManaged);
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn status_reports_hand_edited_rules() {
    let fx = Fx::new(&["ana", "ci"]);
    let config = fx.read(".sops.yaml");
    let stranger = fx.key_of("stranger");
    let ci = fx.key_of("ci");
    let (head, rules) = config.split_once("creation_rules:").unwrap();
    let edited = format!(
        "{head}creation_rules:{}",
        rules.replacen(&ci, &format!("{ci},\n      {stranger}"), 1)
    );
    assert_ne!(edited, config);
    fx.repo.write(".sops.yaml", &edited);
    fx.commit("edit by hand");

    let (mut unlock, _) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert_eq!(status.edited_rules, ["staging"]);
}

#[test]
fn a_group_file_another_rule_claims_is_reported() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.secret("secrets/staging/app.yaml", &["ana", "ben"]);
    fx.commit("file");
    fx.write_config(&["ana"], &[]);
    let config = fx.read(".sops.yaml");
    let claimed = config.replacen(
        "creation_rules:\n",
        &format!(
            "creation_rules:\n  - path_regex: ^secrets/staging/app\\.yaml$\n    age: {}\n",
            fx.key_of("ana")
        ),
        1,
    );
    assert_ne!(claimed, config);
    fx.repo.write(".sops.yaml", &claimed);
    fx.commit("claim");

    let (mut unlock, _) = unlock_as(1);
    let plan = plan(&fx, &mut unlock);
    let blocked = plan
        .blocked
        .iter()
        .find(|(p, _)| p == "secrets/staging/app.yaml")
        .unwrap_or_else(|| panic!("{:?}", plan.blocked));
    assert!(
        blocked
            .1
            .contains("the first creation rule in .sops.yaml that matches it isn't its group's"),
        "{}",
        blocked.1
    );
}

#[test]
fn status_without_attention() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/ok.yaml", &["ana", "ci"]);
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(!status.needs_attention());
}

#[test]
fn status_me_is_none_when_it_would_have_to_ask() {
    let fx = Fx::new(&["ana", "ci"]);
    // Two keys nobody lists: picking one would mean asking.
    let (a, calls) = agent_with(vec![seeded_key(7), seeded_key(8)]);
    let mut unlock = Unlock::new(vec![a], vec![], vec![], false);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.me.is_none());
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn plan_gains_and_losses() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b.yaml", &["ana", "ci"]);
    fx.commit("files");
    // ben granted, ci revoked.
    fx.set_members(&["ana", "ben"], &[]);

    let (mut unlock, calls) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.unreadable.is_empty());
    assert!(p.blocked.is_empty());
    let paths: Vec<&str> = p.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["secrets/staging/a.yaml", "secrets/staging/b.yaml"]);
    for f in &p.files {
        assert_eq!(f.group, "staging");
        assert_eq!(
            f.gains,
            [Access {
                who: "ben".into(),
                kind: MemberKind::Person {
                    fingerprint: fingerprint(2)
                },
                key: fx.ben.age.clone(),
            }]
        );
        assert!(
            f.gains[0].kind
                == MemberKind::Person {
                    fingerprint: fingerprint(2)
                }
        );
        assert!(fingerprint(2).starts_with("SHA256:"));
        assert_eq!(
            f.loses,
            [Access {
                who: "ci".into(),
                kind: MemberKind::Machine,
                key: pub_of(&fx.ci),
            }]
        );
        assert!(f.unknown.is_empty());
        assert!(f.new_data_key);
        assert!(f.rules_change.is_none());
    }
    // One derivation, to check the files can be read.
    assert_eq!(calls.lock().unwrap().sign, 1);
}

#[test]
fn plan_of_up_to_date_files_is_empty() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.files.is_empty() && p.unreadable.is_empty() && p.blocked.is_empty());
}

/// Once ana's entry lists another age key, a file encrypted only for the
/// one it listed before is unreadable to her: sync decrypts with the age
/// key `.sops.yaml` lists now, never with one from git's history.
#[test]
fn sync_reads_only_with_the_listed_age_key() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.secret("secrets/prod/a.yaml", &["ana"]);
    fx.commit("files");
    let sops = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
    let mut k = sops.klavo().unwrap().clone();
    k.people[0] = person_salted("ana", 1, &Salt::generate()).0;
    fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
    fx.commit("a new age key for ana");

    let (mut unlock, calls) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.unreadable, ["secrets/prod/a.yaml"]);
    assert!(p.files.is_empty(), "{p:?}");
    // Only the age key ana's entry lists now.
    assert_eq!(calls.lock().unwrap().sign, 1);
}

/// Without a change of key, a sync asks for your key once.
#[test]
fn sync_without_a_key_change_asks_once() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    fx.secret("secrets/prod/a.yaml", &["ana", "ben"]);
    fx.commit("files");
    let (mut unlock, calls) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 2, "{p:?}");
    run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert_eq!(calls.lock().unwrap().sign, 1);
}

#[test]
fn gain_only_rewraps() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let before = fx.read("secrets/staging/a.yaml");

    let (mut unlock, calls) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1);
    assert!(!p.files[0].new_data_key);
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/a.yaml"]);

    let after = fx.read("secrets/staging/a.yaml");
    assert!(!enc_strings(&before).is_empty());
    assert_eq!(enc_strings(&before), enc_strings(&after));
    assert_eq!(fx.plain_as("secrets/staging/a.yaml", &fx.ben_id), plain());
    assert_eq!(fx.plain_as("secrets/staging/a.yaml", &fx.ci), plain());
    // On the default branch: a new branch named after the date.
    let published = synced.published.unwrap();
    assert_eq!(published.branch.as_deref(), Some("klavo/sync-1970-01-01"));
    assert!(published.pushed);
    assert_eq!(fx.branch(), "klavo/sync-1970-01-01");
    assert_eq!(calls.lock().unwrap().sign, 1);
}

#[test]
fn loss_rotates() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana"], &[]);
    let before = fx.read("secrets/staging/a.yaml");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.files[0].new_data_key);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();

    let after = fx.read("secrets/staging/a.yaml");
    let (old, new) = (enc_strings(&before), enc_strings(&after));
    assert_eq!(old.len(), new.len());
    assert!(new.iter().all(|e| !old.contains(e)), "{old:?} {new:?}");
    assert!(fx.locked_out("secrets/staging/a.yaml", &fx.ci));
    assert_eq!(fx.plain_as("secrets/staging/a.yaml", &fx.ana_id), plain());
    assert_eq!(
        fx.recipients("secrets/staging/a.yaml"),
        std::slice::from_ref(&fx.ana.age)
    );
}

#[test]
fn unknown_kept_unless_dropped() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci", "stranger"]);
    fx.secret(
        "secrets/staging/only.yaml",
        &["ana", "ci", "ben", "stranger"],
    );
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let stranger = pub_of(&fx.stranger);

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let paths: Vec<&str> = p.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        ["secrets/staging/a.yaml", "secrets/staging/only.yaml"]
    );
    for f in &p.files {
        assert_eq!(f.unknown, std::slice::from_ref(&stranger));
        assert!(f.loses.is_empty());
    }
    let only_before = fx.read("secrets/staging/only.yaml");
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    // Only the file with another change (ben gains) is written.
    assert_eq!(synced.written, ["secrets/staging/a.yaml"]);
    assert!(synced.published.is_none());
    assert_eq!(fx.read("secrets/staging/only.yaml"), only_before);
    assert!(fx.recipients("secrets/staging/a.yaml").contains(&stranger));
    assert_eq!(fx.plain_as("secrets/staging/a.yaml", &fx.ben_id), plain());

    // Dropped: gone, with a new data key.
    let before = fx.read("secrets/staging/a.yaml");
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 2);
    let synced = run(&fx.repo, &mut unlock, |ctx| ops::apply(ctx, &p, true, true)).unwrap();
    assert_eq!(
        synced.written,
        ["secrets/staging/a.yaml", "secrets/staging/only.yaml"]
    );
    let after = fx.read("secrets/staging/a.yaml");
    assert!(!fx.recipients("secrets/staging/a.yaml").contains(&stranger));
    assert!(fx.locked_out("secrets/staging/a.yaml", &fx.stranger));
    let old = enc_strings(&before);
    assert!(enc_strings(&after).iter().all(|e| !old.contains(e)));
}

#[test]
fn rules_change_that_exposes_is_blocked() {
    let fx = Fx::new(&["ana", "ci"]);
    let suffix = Rules {
        encrypted_suffix: Some("_secret".into()),
        ..Rules::default()
    };
    fx.secret_with(
        "secrets/staging/suffix.yaml",
        "password: hunter2\n",
        &suffix,
        &["ana", "ci"],
    );
    let regex = Rules {
        unencrypted_regex: Some("^x$".into()),
        ..Rules::default()
    };
    fx.secret_with(
        "secrets/staging/regex.yaml",
        "x: 1\napi_unencrypted: s3cr3t-value\n",
        &regex,
        &["ana", "ci"],
    );
    fx.commit("files");
    let regex_before = fx.read("secrets/staging/regex.yaml");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1);
    let f = &p.files[0];
    assert_eq!(f.path, "secrets/staging/suffix.yaml");
    assert!(f.rules_change.is_some() && f.new_data_key);
    assert!(f.gains.is_empty() && f.loses.is_empty());

    assert_eq!(p.blocked.len(), 1);
    let (path, reason) = &p.blocked[0];
    assert_eq!(path, "secrets/staging/regex.yaml");
    assert!(reason.contains("api_unencrypted"), "{reason}");
    assert!(!reason.contains("s3cr3t"), "{reason}");

    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/suffix.yaml"]);
    assert_eq!(
        fx.meta("secrets/staging/suffix.yaml").rules,
        Rules::sops_default()
    );
    assert!(
        fx.read("secrets/staging/suffix.yaml")
            .contains("password: ENC[")
    );
    assert_eq!(fx.read("secrets/staging/regex.yaml"), regex_before);
}

/// Adds a selector line to the staging group's rule in `.sops.yaml` and
/// commits.
fn add_rule_selector(fx: &Fx, line: &str) {
    fx.repo.write(
        ".sops.yaml",
        &fx.read(".sops.yaml").replace(
            "    klavo_group: staging\n",
            &format!("    klavo_group: staging\n    {line}\n"),
        ),
    );
    fx.commit("rules");
}

/// A staging file holding `src` under sops's default rules, then the
/// group's rule given `selector`.
fn rules_changed_to(src: &str, selector: &str) -> Fx {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret_with(
        "secrets/staging/a.yaml",
        src,
        &Rules::sops_default(),
        &["ana", "ci"],
    );
    fx.commit("files");
    add_rule_selector(&fx, selector);
    fx
}

#[test]
fn rules_change_shows_old_and_new_rules() {
    let fx = rules_changed_to("password: hunter2\n", "encrypted_regex: '^password$'");
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1, "{p:?}");
    assert_eq!(
        p.files[0].rules_change,
        Some(RulesChange {
            from: Rules::sops_default(),
            to: Rules {
                encrypted_regex: Some("^password$".into()),
                ..Rules::default()
            },
        })
    );
}

/// Applying `p` stops with what sops would leave in plain text, before
/// anything is written or committed.
fn expect_exposed(fx: &Fx, what: &str) {
    let (mut unlock, _) = unlock_as(1);
    let p = plan(fx, &mut unlock);
    let paths: Vec<&str> = p.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["secrets/staging/a.yaml"], "{p:?}");
    let before = fx.read("secrets/staging/a.yaml");
    let head = fx.head();
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap_err();
    match &err {
        Error::WouldExpose { path, what: shown } => {
            assert_eq!(path, "secrets/staging/a.yaml");
            assert_eq!(shown, what);
        }
        other => panic!("{other:?}"),
    }
    assert!(!err.to_string().contains("hunter2"), "{err}");
    assert!(!err.to_string().contains("s3cret"), "{err}");
    assert_eq!(fx.read("secrets/staging/a.yaml"), before);
    assert_eq!(fx.head(), head);
}

#[test]
fn rules_sops_reads_differently_are_caught_before_writing() {
    // Klavo's regex reads `[p&&[p]]` as `p`; sops's as a class of `p`, `&`
    // and `[`, followed by `]`.
    let fx = rules_changed_to(
        "password: hunter2\n",
        "encrypted_regex: '^[p&&[p]]assword$'",
    );
    expect_exposed(&fx, "`password`");
}

#[test]
fn ascii_only_classes_in_sops_are_caught_before_writing() {
    let fx = rules_changed_to(
        "password: hunter2\ncontraseña: s3cret\n",
        "encrypted_regex: '^\\w+$'",
    );
    expect_exposed(&fx, "`contraseña`");
}

#[test]
fn plaintext_and_broken_files_are_blocked() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.repo.write("secrets/staging/plain.yaml", "a: 1\n");
    fx.repo
        .write("secrets/staging/conflict.yaml", "<<<<<<< HEAD\na: [\n");
    fx.commit("files");
    let (mut unlock, calls) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let blocked: Vec<&str> = p.blocked.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        blocked,
        [
            "secrets/staging/conflict.yaml",
            "secrets/staging/plain.yaml"
        ]
    );
    assert!(p.files.is_empty());
    // Nothing to decrypt: no approval.
    assert_eq!(calls.lock().unwrap().sign, 0);
}

/// Planning reads metadata only, so a file changed without its key shows
/// up in the plan; applying it stops before anything is written, whether
/// the file would only gain a recipient or get a new data key.
#[test]
fn tampered_file_stops_the_sync_without_its_content() {
    for members in [&["ana", "ci", "ben"][..], &["ana"][..]] {
        let fx = Fx::new(&["ana", "ci"]);
        fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
        // Swap two encrypted values: they no longer decrypt where they are.
        let text = fx.read("secrets/staging/a.yaml");
        let enc = enc_strings(&text);
        let swapped = text
            .replacen(&enc[0], "@@", 1)
            .replacen(&enc[1], &enc[0], 1)
            .replacen("@@", &enc[1], 1);
        fx.repo.write("secrets/staging/a.yaml", &swapped);
        fx.commit("files");
        fx.set_members(members, &[]);
        let head = fx.head();

        let (mut unlock, _) = unlock_as(1);
        let p = plan(&fx, &mut unlock);
        assert_eq!(p.files.len(), 1, "{members:?}: {p:?}");
        let err = run(&fx.repo, &mut unlock, |ctx| {
            ops::apply(ctx, &p, false, false)
        })
        .unwrap_err();
        match &err {
            Error::SyncFailed {
                written, failed, ..
            } => {
                assert!(written.is_empty(), "{members:?}: {err}");
                assert_eq!(failed, "secrets/staging/a.yaml");
            }
            other => panic!("{members:?}: expected SyncFailed, got {other:?}"),
        }
        let shown = err.to_string();
        assert!(
            shown.contains("git checkout -- secrets/staging/a.yaml"),
            "{shown}"
        );
        assert!(
            !shown.contains("password") && !shown.contains("hunter2"),
            "{shown}"
        );
        assert_eq!(fx.read("secrets/staging/a.yaml"), swapped);
        assert_eq!(fx.head(), head);
    }
}

#[test]
fn unreadable_files_listed() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/ci-only.yaml", &["ci"]);
    fx.commit("files");
    let before = fx.read("secrets/staging/ci-only.yaml");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.unreadable, ["secrets/staging/ci-only.yaml"]);
    assert!(p.files.is_empty());
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert!(synced.written.is_empty());
    assert!(synced.published.is_none());
    assert_eq!(fx.read("secrets/staging/ci-only.yaml"), before);
}

#[test]
fn sync_refuses_uncommitted_sops_yaml() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    let before = fx.read("secrets/staging/a.yaml");

    let (mut unlock, _) = unlock_as(1);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::grant(ctx, "ben", &["staging".to_string()], true)
    })
    .unwrap();
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1);
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap_err();
    assert!(
        matches!(&err, Error::Dirty { files } if files.contains(&".sops.yaml".to_string())),
        "{err:?}"
    );
    assert_eq!(fx.read("secrets/staging/a.yaml"), before);

    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/a.yaml"]);
    assert!(synced.published.is_none());
    assert_eq!(fx.plain_as("secrets/staging/a.yaml", &fx.ben_id), plain());
}

#[test]
fn sync_refuses_uncommitted_secret_file() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana"], &[]);
    // Changed again, not committed.
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap_err();
    assert!(
        matches!(&err, Error::Dirty { files } if files == &["secrets/staging/a.yaml".to_string()]),
        "{err:?}"
    );
}

#[test]
fn sync_on_feature_branch_commits_there() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.repo.git(&["push"]);
    fx.repo.git(&["checkout", "-b", "klavo/onboard-ben"]);
    fx.set_members(&["ana", "ci", "ben"], &[]);
    fx.repo.git(&["push", "-u", "origin", "klavo/onboard-ben"]);

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    let published = synced.published.unwrap();
    assert_eq!(published.branch.as_deref(), Some("klavo/onboard-ben"));
    assert!(published.pushed, "{published:?}");
    assert_eq!(fx.branch(), "klavo/onboard-ben");
    let remote = fx.repo.origin_git(&["rev-parse", "klavo/onboard-ben"]);
    assert_eq!(remote.trim(), fx.head());
    let changed = fx.repo.git(&["show", "--name-only", "--format=", "HEAD"]);
    assert_eq!(changed.trim(), "secrets/staging/a.yaml");
}

#[test]
fn failure_midway_commits_nothing() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a/one.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b/two.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let head = fx.head();
    let two_before = fx.read("secrets/staging/b/two.yaml");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 2);
    let second = fx.repo.path().join("secrets/staging/b/two.yaml");
    let read_only = ReadOnly::new(&second);
    let result = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    });
    drop(read_only);

    match result {
        Err(Error::SyncFailed {
            written,
            failed,
            reason,
        }) => {
            assert_eq!(written, ["secrets/staging/a/one.yaml"]);
            assert_eq!(failed, "secrets/staging/b/two.yaml");
            assert!(!reason.is_empty());
        }
        other => panic!("expected SyncFailed, got {other:?}"),
    }
    assert_eq!(
        fx.plain_as("secrets/staging/a/one.yaml", &fx.ben_id),
        plain()
    );
    assert_eq!(
        fx.plain_as("secrets/staging/a/one.yaml", &fx.ana_id),
        plain()
    );
    assert_eq!(fx.read("secrets/staging/b/two.yaml"), two_before);
    assert_eq!(fx.head(), head);
    assert_eq!(fx.branch(), "main");
    let leftovers: Vec<_> = std::fs::read_dir(fx.repo.path().join("secrets/staging/a"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, ["one.yaml"]);
}

/// Makes a file (and, on Unix, its directory) read-only until dropped.
struct ReadOnly {
    file: std::path::PathBuf,
}

impl ReadOnly {
    fn new(file: &std::path::Path) -> ReadOnly {
        set_read_only(file, true);
        ReadOnly {
            file: file.to_path_buf(),
        }
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        set_read_only(&self.file, false);
    }
}

#[cfg(unix)]
fn set_read_only(file: &std::path::Path, on: bool) {
    use std::os::unix::fs::PermissionsExt;
    let dir = file.parent().unwrap();
    let (f, d) = if on { (0o444, 0o555) } else { (0o644, 0o755) };
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(f)).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(d)).unwrap();
}

#[cfg(windows)]
fn set_read_only(file: &std::path::Path, on: bool) {
    let mut perms = std::fs::metadata(file).unwrap().permissions();
    perms.set_readonly(on);
    std::fs::set_permissions(file, perms).unwrap();
}

fn ben_access(seed: u8, age: &str) -> Access {
    Access {
        who: "ben".into(),
        kind: MemberKind::Person {
            fingerprint: fingerprint(seed),
        },
        key: age.into(),
    }
}

#[test]
fn remove_then_sync_rotates() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ben"]);
    fx.secret("secrets/staging/b.yaml", &["ana", "ben", "stranger"]);
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    run(&fx.repo, &mut unlock, |ctx| ops::remove(ctx, "ben", false)).unwrap();

    // ben is no longer listed, but he was: his key is a loss, not unknown.
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    let state = |p: &str| {
        status
            .files
            .iter()
            .find(|f| f.path == p)
            .unwrap()
            .state
            .clone()
    };
    assert_eq!(
        state("secrets/staging/a.yaml"),
        FileState::NeedsSync {
            rules_differ: false
        }
    );
    assert_eq!(
        state("secrets/staging/b.yaml"),
        FileState::UnknownRecipients {
            keys: vec![pub_of(&fx.stranger)]
        }
    );
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 2);
    for f in &p.files {
        assert_eq!(f.loses, [ben_access(2, &fx.ben.age)], "{}", f.path);
        assert!(f.gains.is_empty());
        assert!(f.new_data_key);
    }
    // A key nobody was ever listed with stays unknown.
    assert!(p.files[0].unknown.is_empty());
    assert_eq!(p.files[1].unknown, [pub_of(&fx.stranger)]);

    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert_eq!(synced.written.len(), 2);
    for path in ["secrets/staging/a.yaml", "secrets/staging/b.yaml"] {
        assert!(fx.locked_out(path, &fx.ben_id), "{path}");
        assert_eq!(fx.plain_as(path, &fx.ana_id), plain());
    }
    assert!(
        fx.recipients("secrets/staging/b.yaml")
            .contains(&pub_of(&fx.stranger))
    );
}

#[test]
fn replaced_key_is_a_loss() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ben"]);
    fx.commit("files");
    let (new_ben, _) = person("ben", 3);
    let sops = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
    let mut k = sops.klavo().unwrap().clone();
    k.set_person_keys(
        "ben",
        new_ben.ssh.clone(),
        new_ben.age.clone(),
        new_ben.salt.clone().unwrap(),
        new_ben.proof.clone(),
    )
    .unwrap();
    fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
    fx.commit("ben's new key");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1);
    let f = &p.files[0];
    assert_eq!(f.gains, [ben_access(3, &new_ben.age)]);
    assert_eq!(f.loses, [ben_access(2, &fx.ben.age)]);
    assert!(f.unknown.is_empty());
    assert!(f.new_data_key);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert!(fx.locked_out("secrets/staging/a.yaml", &fx.ben_id));
}

#[test]
fn apply_refuses_a_plan_that_changed() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana"], &[]);
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let before = fx.read("secrets/staging/a.yaml");
    // Someone grants ben before the plan is applied.
    fx.set_members(&["ana", "ben"], &[]);
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap_err();
    assert!(matches!(err, Error::PlanChanged), "{err:?}");
    assert!(err.to_string().contains("klavo sync"));
    assert_eq!(fx.read("secrets/staging/a.yaml"), before);
}

#[test]
fn non_age_file_in_a_group_is_blocked() {
    let fx = Fx::new(&["ana"]);
    fx.repo.write(
        "secrets/staging/kms.yaml",
        &encrypt_with_kms("a: 1\n", &[&fx.ana_id, &fx.ci]),
    );
    // A key type newer than Klavo's list counts as a key that isn't age's.
    let future = encrypt_for_keys(
        Format::Yaml,
        "a: 1\n",
        &Rules::sops_default(),
        &[fx.key_of("ana"), fx.key_of("ci")],
    )
    .replacen(
        "\nsops:\n",
        "\nsops:\n    future_kms:\n        - id: x\n",
        1,
    );
    fx.repo.write("secrets/staging/future.yaml", &future);
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.needs_attention());
    // Neither file ever reaches sops, which would try their other keys.
    let asked = Cell::new(0);
    let mut sops = counted(&asked);
    let p = run_with(&fx.repo, &mut unlock, &mut sops, |ctx| {
        ops::plan(ctx, false)
    })
    .unwrap();
    let blocked: Vec<&str> = p.blocked.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        blocked,
        ["secrets/staging/future.yaml", "secrets/staging/kms.yaml"]
    );
    for (path, reason) in &p.blocked {
        assert!(reason.contains("KMS"), "{path}: {reason}");
    }
    assert!(p.files.is_empty(), "{p:?}");
    let synced = run_with(&fx.repo, &mut unlock, &mut sops, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert!(synced.written.is_empty());
    assert_eq!(asked.get(), 0);
}

#[cfg(unix)]
#[test]
fn commit_failure_lists_written_files() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let hook = fx.repo.path().join(".git/hooks/pre-commit");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let head = fx.head();

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap_err();
    match &err {
        Error::NotCommitted { files, branch, .. } => {
            assert_eq!(files, &["secrets/staging/a.yaml".to_string()]);
            assert_eq!(branch.as_deref(), Some("klavo/sync-1970-01-01"));
        }
        other => panic!("expected NotCommitted, got {other:?}"),
    }
    let text = err.to_string();
    for part in [
        "secrets/staging/a.yaml",
        "`klavo/sync-1970-01-01`",
        "git commit -- secrets/staging/a.yaml",
        "git push -u origin klavo/sync-1970-01-01",
        "git checkout main",
        "git branch -D klavo/sync-1970-01-01",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(!text.contains("klavo sync"), "{text}");
    assert_eq!(fx.head(), head);
    assert_eq!(fx.plain_as("secrets/staging/a.yaml", &fx.ben_id), plain());
}

#[test]
fn status_survives_agent_errors() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    fx.commit("files");
    let broken = FakeAgent::new(vec![seeded_key(1)]).reply_with(vec![klavo::agent::wire::FAILURE]);
    let a = Agent::new(AgentKind::EnvSocket, "test".into(), Box::new(broken));
    let mut unlock = Unlock::new(vec![a], vec![], vec![], false);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.me.is_none());
    assert_eq!(status.files.len(), 1);
    assert!(status.needs_attention());

    // A key named with --key that no agent holds is still an error.
    let (mut unlock, _) = unlock_as(1);
    let missing = fingerprint(9);
    let err = run_key(&fx.repo, &mut unlock, Some(&missing), ops::status).unwrap_err();
    assert!(matches!(err, Error::KeyNotFound { .. }), "{err:?}");
}

#[test]
fn plaintext_file_is_blocked_with_the_way_out() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.repo.write("secrets/staging/plain.yaml", "a: 1\n");
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let path = "secrets/staging/plain.yaml";
    assert_eq!(
        p.blocked,
        [(
            path.to_string(),
            Error::PlaintextInGroup { path: path.into() }.to_string()
        )]
    );
}

/// Writes `.sops.yaml` with ben's entry changed by `edit`, as only a hand
/// edit can produce, and commits it.
fn hand_edit_ben(fx: &Fx, edit: impl FnOnce(&mut Person)) {
    let sops = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
    let mut k = sops.klavo().unwrap().clone();
    let ben = k.people.iter_mut().find(|p| p.name == "ben").unwrap();
    edit(ben);
    fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
    fx.commit("ben's entry, by hand");
}

fn expect_unproven(err: &Error, who: &[&str]) {
    match err {
        Error::Unproven { names } => assert_eq!(names, who),
        other => panic!("expected Unproven, got {other:?}"),
    }
    let text = err.to_string();
    assert!(text.contains("klavo onboard"), "{text}");
    assert!(text.contains("on this branch"), "{text}");
}

#[test]
fn hand_edited_age_key_is_refused() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ben"]);
    fx.commit("files");
    // ben's SSH key and proof stay; the age key is someone else's.
    let stranger = pub_of(&fx.stranger);
    hand_edit_ben(&fx, |ben| ben.age = stranger);
    let (mut unlock, calls) = unlock_as(1);
    let err = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, false)).unwrap_err();
    expect_unproven(&err, &["ben"]);
    // Refused before anything is decrypted.
    assert_eq!(calls.lock().unwrap().sign, 0);

    // The way out works: ben lists a new salt and the age key it gives,
    // and the file is re-encrypted for that key instead of his old one.
    let (mut bens, _) = unlock_as(2);
    run(&fx.repo, &mut bens, |ctx| {
        ops::onboard(ctx, &[], None, false, false)
    })
    .unwrap();
    let listed = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
    let ben = listed.klavo().unwrap().people[1].clone();
    assert_eq!(ben.name, "ben");
    assert!(ben.proven(), "{ben:?}");
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1, "{p:?}");
    assert_eq!(p.files[0].gains, [ben_access(2, &ben.age)]);
    assert_eq!(p.files[0].loses, [ben_access(2, &fx.ben.age)]);
}

#[test]
fn someone_elses_ssh_key_with_another_age_key_is_refused() {
    let fx = Fx::new(&["ana"]);
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    fx.commit("files");
    // dave's real public SSH key, listed by someone else (key 6) with
    // their own age key. Klavo derives nothing here: only a proof can tell.
    let dave_ssh = agent_key(&seeded_key(5)).public_line();
    let theirs = pub_of(&fx.stranger);
    for proof in [
        None,
        Some(proof(
            &seeded_key(6),
            &theirs,
            &fx.ana.salt.clone().unwrap(),
        )),
        fx.ana.proof.clone(),
    ] {
        let sops = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
        let mut k = sops.klavo().unwrap().clone();
        k.people.retain(|p| p.name != "dave");
        k.add_person(Person {
            salt: Some(Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap()),
            name: "dave".into(),
            ssh: dave_ssh.clone(),
            age: theirs.clone(),
            proof,
        })
        .unwrap();
        k.groups[0].members = vec!["ana".into(), "dave".into()];
        fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
        fx.commit("dave");
        let (mut unlock, _) = unlock_as(1);
        let err = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, false)).unwrap_err();
        expect_unproven(&err, &["dave"]);
    }
}

/// A person first listed with the wrong age key used to block every sync
/// for good once listed correctly. Their proof is what counts now.
#[test]
fn wrong_first_listing_is_fixed_by_onboarding() {
    let fx = Fx::new(&["ana", "ben"]);
    let stranger = pub_of(&fx.stranger);
    // Rewrite the history: ben's oldest listing has the wrong age key.
    fx.repo.git(&["reset", "--hard", "HEAD~1"]);
    let sops = SopsYaml::parse(&sops_yaml(&fx.klavo(&["ana", "ben"]), &[])).unwrap();
    let mut k = sops.klavo().unwrap().clone();
    let ben = k.people.iter_mut().find(|p| p.name == "ben").unwrap();
    ben.age = stranger.clone();
    ben.proof = None;
    fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
    fx.commit("ben, listed by hand");
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    fx.commit("files");

    let (mut unlock, _) = unlock_as(1);
    let err = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, false)).unwrap_err();
    expect_unproven(&err, &["ben"]);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert_eq!(status.unproven, ["ben"]);
    assert!(status.needs_attention());

    // ben onboards on this branch; then the sync goes through.
    let (mut bens, _) = unlock_as(2);
    run(&fx.repo, &mut bens, |ctx| {
        ops::onboard(ctx, &[], None, false, false)
    })
    .unwrap();
    // His entry now has a salt of its own, and the age key it gives.
    let listed = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
    let ben = listed.klavo().unwrap().people[1].clone();
    assert_eq!(ben.name, "ben");
    assert_ne!(ben.age, stranger);
    assert!(ben.proven(), "{ben:?}");
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1, "{p:?}");
    assert_eq!(p.files[0].gains, [ben_access(2, &ben.age)]);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert!(status.unproven.is_empty());
}

#[test]
fn missing_proof_needs_attention() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/ok.yaml", &["ana", "ci"]);
    fx.commit("files");
    hand_edit_ben(&fx, |ben| ben.proof = None);
    let (mut unlock, calls) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    assert_eq!(status.unproven, ["ben"]);
    assert!(status.needs_attention());
    assert_eq!(calls.lock().unwrap().sign, 0);
}

/// After a failure midway, the files already written count as up to date;
/// the next run commits them along with the rest.
#[test]
fn rerun_after_a_failure_commits_every_rotated_file() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a/one.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b/two.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let second = fx.repo.path().join("secrets/staging/b/two.yaml");
    let read_only = ReadOnly::new(&second);
    let failed = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    });
    drop(read_only);
    assert!(
        matches!(failed, Err(Error::SyncFailed { .. })),
        "{failed:?}"
    );

    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1, "{p:?}");
    assert_eq!(p.leftovers, ["secrets/staging/a/one.yaml"], "{p:?}");
    run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    let committed = fx.repo.git(&["show", "--name-only", "--format=", "HEAD"]);
    let mut committed: Vec<&str> = committed.lines().collect();
    committed.sort();
    assert_eq!(
        committed,
        ["secrets/staging/a/one.yaml", "secrets/staging/b/two.yaml"]
    );
    for path in ["secrets/staging/a/one.yaml", "secrets/staging/b/two.yaml"] {
        assert_eq!(fx.plain_as(path, &fx.ben_id), plain(), "{path}");
    }
    assert!(fx.repo.git(&["status", "--porcelain"]).trim().is_empty());
}

/// A value set with `klavo set` in another group and not committed yet.
fn set_uncommitted(fx: &Fx, path: &str) {
    let (mut unlock, _) = unlock_as(1);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::set(ctx, path, "token", Zeroizing::new("changed".into()))
    })
    .unwrap();
}

#[test]
fn uncommitted_change_in_another_group_is_refused() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.secret("secrets/prod/p.yaml", &["ana"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    set_uncommitted(&fx, "secrets/prod/p.yaml");
    let staging_before = fx.read("secrets/staging/a.yaml");
    let prod_after_set = fx.read("secrets/prod/p.yaml");
    let head = fx.head();

    // Refused before anything is asked: no approval.
    let (mut unlock, calls) = unlock_as(1);
    let err = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, false)).unwrap_err();
    assert!(
        matches!(&err, Error::Dirty { files } if files == &["secrets/prod/p.yaml".to_string()]),
        "{err:?}"
    );
    assert!(err.to_string().contains("commit or stash"), "{err}");
    assert_eq!(calls.lock().unwrap().sign, 0);

    // A plan made without committing in mind can't sweep it in either.
    let p = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, true)).unwrap();
    assert!(p.leftovers.is_empty(), "{p:?}");
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap_err();
    assert!(matches!(&err, Error::Dirty { .. }), "{err:?}");
    assert_eq!(fx.read("secrets/staging/a.yaml"), staging_before);
    assert_eq!(fx.read("secrets/prod/p.yaml"), prod_after_set);
    assert_eq!(fx.head(), head);
    assert_eq!(fx.branch(), "main");

    // Without a commit, nothing is swept, so nothing is refused.
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/a.yaml"]);
    assert!(synced.published.is_none());
    assert_eq!(fx.read("secrets/prod/p.yaml"), prod_after_set);
}

#[test]
fn hand_changed_file_in_the_synced_group_is_refused() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b.yaml", &["ana"]);
    fx.commit("files");
    // ci leaves: a.yaml needs a sync, b.yaml is up to date.
    fx.set_members(&["ana"], &[]);
    // b.yaml changed by hand, still encrypted for the group.
    fx.secret_with(
        "secrets/staging/b.yaml",
        "token: other\n",
        &Rules::sops_default(),
        &["ana"],
    );
    let a_before = fx.read("secrets/staging/a.yaml");
    let (mut unlock, calls) = unlock_as(1);
    let err = run(&fx.repo, &mut unlock, |ctx| ops::plan(ctx, false)).unwrap_err();
    assert!(
        matches!(&err, Error::Dirty { files } if files == &["secrets/staging/b.yaml".to_string()]),
        "{err:?}"
    );
    assert_eq!(calls.lock().unwrap().sign, 0);
    assert_eq!(fx.read("secrets/staging/a.yaml"), a_before);
}

/// Only files whose committed version needed a sync count as left over
/// from one; the rest of the working tree stays out of the commit.
#[test]
fn rerun_commits_only_what_an_earlier_sync_left() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a/one.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b/two.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let read_only = ReadOnly::new(&fx.repo.path().join("secrets/staging/b/two.yaml"));
    let failed = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    });
    drop(read_only);
    assert!(
        matches!(failed, Err(Error::SyncFailed { .. })),
        "{failed:?}"
    );
    // Something unrelated to the sync, outside every group.
    fx.repo.write("README.md", "changed\n");

    let p = plan(&fx, &mut unlock);
    assert_eq!(p.leftovers, ["secrets/staging/a/one.yaml"]);
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/b/two.yaml"]);
    let committed = fx.repo.git(&["show", "--name-only", "--format=", "HEAD"]);
    let mut committed: Vec<&str> = committed.lines().collect();
    committed.sort();
    assert_eq!(
        committed,
        ["secrets/staging/a/one.yaml", "secrets/staging/b/two.yaml"]
    );
    let left = fx.repo.git(&["status", "--porcelain"]);
    assert_eq!(left.trim(), "M README.md");
}

#[test]
fn adding_a_member_keeps_value_lines() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    let before = fx.read("secrets/staging/a.yaml");
    let (mut unlock, _) = unlock_as(1);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::grant(ctx, "ben", &["staging".to_string()], false)
    })
    .unwrap();

    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1, "{p:?}");
    assert!(!p.files[0].new_data_key);
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert_eq!(synced.written, ["secrets/staging/a.yaml"]);

    let after = fx.read("secrets/staging/a.yaml");
    assert!(!enc_lines(&before).is_empty());
    assert_eq!(enc_lines(&before), enc_lines(&after));
    assert_eq!(fx.plain_as("secrets/staging/a.yaml", &fx.ben_id), plain());
    let mut got = fx.recipients("secrets/staging/a.yaml");
    got.sort();
    let mut want = vec![fx.key_of("ana"), fx.key_of("ben"), fx.key_of("ci")];
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn removing_a_member_rotates_and_locks_them_out() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    let before = fx.read("secrets/staging/a.yaml");
    let (mut unlock, _) = unlock_as(1);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::revoke(ctx, "ci", &["staging".to_string()], false)
    })
    .unwrap();

    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1, "{p:?}");
    assert!(p.files[0].new_data_key);
    run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();

    let after = fx.read("secrets/staging/a.yaml");
    let (old, new) = (enc_lines(&before), enc_lines(&after));
    assert_eq!(old.len(), new.len());
    assert!(new.iter().all(|l| !old.contains(l)), "{old:?} {new:?}");
    assert!(fx.locked_out("secrets/staging/a.yaml", &fx.ci));
    assert_eq!(fx.plain_as("secrets/staging/a.yaml", &fx.ana_id), plain());
    assert_eq!(
        fx.recipients("secrets/staging/a.yaml"),
        std::slice::from_ref(&fx.ana.age)
    );
}

const INI: &str = "[db]\npassword = hunter2\nuser = app\n";

#[test]
fn ini_and_binary_files_sync() {
    let fx = Fx::new(&["ana", "ci"]);
    let keys = [fx.key_of("ana"), fx.key_of("ci")];
    fx.repo.write(
        "secrets/staging/app.ini",
        &encrypt_for_keys(Format::Ini, INI, &Rules::sops_default(), &keys),
    );
    fx.repo.write(
        "secrets/staging/tls.key",
        &sops_binary("-----KEY-----\n", &keys),
    );
    fx.commit("files");
    let files = ["secrets/staging/app.ini", "secrets/staging/tls.key"];
    let originals: Vec<String> = files.iter().map(|f| fx.decrypted(f, &fx.ana_id)).collect();
    assert_eq!(originals[1], "-----KEY-----\n");

    // ben gains access: the values stay as they are.
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let before: Vec<String> = files.iter().map(|f| fx.read(f)).collect();
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.blocked.is_empty(), "{p:?}");
    let planned: Vec<&str> = p.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(planned, files);
    assert!(p.files.iter().all(|f| !f.new_data_key), "{p:?}");
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert_eq!(synced.written, files);
    for (i, f) in files.iter().enumerate() {
        assert_eq!(fx.decrypted(f, &fx.ben_id), originals[i], "{f}");
        assert_eq!(enc_lines(&before[i]), enc_lines(&fx.read(f)), "{f}");
    }
    fx.commit("ben");

    // ci loses access: a new data key, and ci can't open either file.
    fx.set_members(&["ana", "ben"], &[]);
    let before: Vec<String> = files.iter().map(|f| fx.read(f)).collect();
    let p = plan(&fx, &mut unlock);
    assert!(p.blocked.is_empty(), "{p:?}");
    assert!(p.files.iter().all(|f| f.new_data_key), "{p:?}");
    let synced = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert_eq!(synced.written, files);
    for (i, f) in files.iter().enumerate() {
        assert!(fx.locked_out(f, &fx.ci), "{f}");
        assert_eq!(fx.decrypted(f, &fx.ana_id), originals[i], "{f}");
        assert_eq!(fx.decrypted(f, &fx.ben_id), originals[i], "{f}");
        let old = enc_strings(&before[i]);
        let new = enc_strings(&fx.read(f));
        assert!(new.iter().all(|e| !old.contains(e)), "{f}");
    }
}

#[test]
fn rules_change_on_ini_is_blocked() {
    let fx = Fx::new(&["ana", "ci"]);
    let only_password = Rules {
        encrypted_regex: Some("^password$".into()),
        ..Rules::default()
    };
    let keys = [fx.key_of("ana"), fx.key_of("ci")];
    fx.repo.write(
        "secrets/staging/app.ini",
        &encrypt_for_keys(Format::Ini, INI, &only_password, &keys),
    );
    fx.commit("files");
    let before = fx.read("secrets/staging/app.ini");

    let (mut unlock, calls) = unlock_as(1);
    let asked = Cell::new(0);
    let p = run_with(&fx.repo, &mut unlock, &mut counted(&asked), |ctx| {
        ops::plan(ctx, false)
    })
    .unwrap();
    assert!(p.files.is_empty(), "{p:?}");
    assert_eq!(p.blocked.len(), 1, "{p:?}");
    let (path, reason) = &p.blocked[0];
    assert_eq!(path, "secrets/staging/app.ini");
    assert!(
        reason.contains("re-encrypt it with `sops` by hand"),
        "{reason}"
    );
    // Nothing was decrypted to find that out.
    assert_eq!(asked.get(), 0);
    assert_eq!(calls.lock().unwrap().sign, 0);
    assert_eq!(fx.read("secrets/staging/app.ini"), before);
}

#[test]
fn nothing_to_do_never_resolves_sops() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    let (mut unlock, calls) = unlock_as(1);
    let asked = Cell::new(0);
    let mut sops = counted(&asked);
    let p = run_with(&fx.repo, &mut unlock, &mut sops, |ctx| {
        ops::plan(ctx, false)
    })
    .unwrap();
    assert!(p.files.is_empty(), "{p:?}");
    let synced = run_with(&fx.repo, &mut unlock, &mut sops, |ctx| {
        ops::apply(ctx, &p, false, false)
    })
    .unwrap();
    assert!(synced.written.is_empty());
    assert_eq!(asked.get(), 0);
    assert_eq!(calls.lock().unwrap().sign, 0);
}

#[test]
fn plan_needs_no_decryption_for_recipient_changes() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/b.yaml", &["ana", "ci"]);
    fx.secret("secrets/staging/ci-only.yaml", &["ci"]);
    fx.commit("files");
    // ben gains, ci loses.
    fx.set_members(&["ana", "ben"], &[]);

    let (mut unlock, calls) = unlock_as(1);
    let asked = Cell::new(0);
    let p = run_with(&fx.repo, &mut unlock, &mut counted(&asked), |ctx| {
        ops::plan(ctx, false)
    })
    .unwrap();
    let paths: Vec<&str> = p.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["secrets/staging/a.yaml", "secrets/staging/b.yaml"]);
    assert!(
        p.files
            .iter()
            .all(|f| !f.gains.is_empty() && !f.loses.is_empty() && f.rules_change.is_none()),
        "{p:?}"
    );
    // Whether a file can be read comes from its recipients.
    assert_eq!(p.unreadable, ["secrets/staging/ci-only.yaml"]);
    assert_eq!(asked.get(), 0);
    // One approval, for the keys to compare with the recipients.
    assert_eq!(calls.lock().unwrap().sign, 1);
}

/// A `sops` that does nothing and succeeds: `updatekeys` leaves the copy
/// as it was, so the output isn't for the new members.
#[cfg(unix)]
fn idle_sops(dir: &std::path::Path) -> Sops {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("sops");
    std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    Sops::at(path)
}

#[cfg(unix)]
#[test]
fn output_for_other_recipients_stops_the_sync_as_a_bug() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let before = fx.read("secrets/staging/a.yaml");
    let head = fx.head();

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1, "{p:?}");
    let dir = tempfile::tempdir().unwrap();
    let err = run_with(
        &fx.repo,
        &mut unlock,
        &mut LazySops::ready(idle_sops(dir.path())),
        |ctx| ops::apply(ctx, &p, false, false),
    )
    .unwrap_err();
    assert!(matches!(err, Error::SopsOutput { .. }), "{err:?}");
    let shown = err.to_string();
    assert!(shown.contains("This is a bug in Klavo"), "{shown}");
    assert!(shown.contains("secrets/staging/a.yaml"), "{shown}");
    assert_eq!(fx.read("secrets/staging/a.yaml"), before);
    assert_eq!(fx.head(), head);
    assert_eq!(fx.branch(), "main");
}

/// A `sops` that fails on `updatekeys` with `message`, and does nothing
/// otherwise.
#[cfg(unix)]
fn sops_failing_updatekeys(dir: &std::path::Path, message: &str) -> Sops {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("sops");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = updatekeys ]; then echo '{message}' >&2; exit 1; fi\ndone\nexit 0\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    Sops::at(path)
}

#[cfg(unix)]
#[test]
fn a_failing_updatekeys_says_sops_could_not_re_key_it() {
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ci"]);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let before = fx.read("secrets/staging/a.yaml");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let dir = tempfile::tempdir().unwrap();
    let err = run_with(
        &fx.repo,
        &mut unlock,
        &mut LazySops::ready(sops_failing_updatekeys(dir.path(), "no key could be used")),
        |ctx| ops::apply(ctx, &p, false, true),
    )
    .unwrap_err();
    match &err {
        Error::SyncFailed {
            written,
            failed,
            reason,
        } => {
            assert!(written.is_empty());
            assert_eq!(failed, "secrets/staging/a.yaml");
            assert_eq!(
                reason,
                "sops couldn't re-key it (exit status 1): run the command again; if it keeps failing, report it at https://github.com/rustware/klavo/issues"
            );
        }
        other => panic!("expected SyncFailed, got {other:?}"),
    }
    assert_eq!(fx.read("secrets/staging/a.yaml"), before);
}

/// sops quotes the plaintext when a value's type tag was changed: neither
/// the plan, which decrypts a file whose rules change, nor `apply` may
/// show it.
#[test]
fn a_changed_type_tag_never_shows_the_value_in_sync() {
    const VALUE: &str = "SENTINEL-VALUE-42";
    let fx = Fx::new(&["ana", "ci"]);
    // Other rules than the group's: the plan decrypts it.
    let regex = Rules {
        encrypted_regex: Some("^token$".into()),
        ..Rules::default()
    };
    fx.secret_with(
        "secrets/staging/rules.yaml",
        &format!("token: {VALUE}\n"),
        &regex,
        &["ana", "ci"],
    );
    let rules_text = fx.read("secrets/staging/rules.yaml");
    fx.repo.write(
        "secrets/staging/rules.yaml",
        &common::secrets::retyped(&rules_text, "token"),
    );
    fx.commit("files");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.files.is_empty(), "{p:?}");
    assert_eq!(p.blocked.len(), 1, "{p:?}");
    let (path, reason) = &p.blocked[0];
    assert_eq!(path, "secrets/staging/rules.yaml");
    assert!(!reason.contains(VALUE), "{reason}");
    assert!(
        reason.contains("it was changed without its key, so sops refuses it"),
        "{reason}"
    );

    // The group's rules, and a new member: `apply` decrypts it first.
    let fx = Fx::new(&["ana", "ci"]);
    fx.secret_with(
        "secrets/staging/a.yaml",
        &format!("token: {VALUE}\n"),
        &Rules::sops_default(),
        &["ana", "ci"],
    );
    let text = fx.read("secrets/staging/a.yaml");
    fx.repo.write(
        "secrets/staging/a.yaml",
        &common::secrets::retyped(&text, "token"),
    );
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 1, "{p:?}");
    let err = run(&fx.repo, &mut unlock, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap_err();
    let shown = err.to_string();
    assert!(matches!(err, Error::SyncFailed { .. }), "{err:?}");
    assert!(!shown.contains(VALUE), "{shown}");
    assert!(
        shown.contains("it was changed without its key, so sops refuses it"),
        "{shown}"
    );
}

/// A file whose recipients match its group, but which also lists a key
/// type newer than Klavo's list: `status`, `edit` and `sync` all treat it
/// as a file with keys that aren't age keys.
#[test]
fn an_unknown_key_type_is_the_same_to_every_command() {
    let fx = Fx::new(&["ana", "ci"]);
    let path = "secrets/staging/future.yaml";
    let future = encrypt_for_keys(
        Format::Yaml,
        "a: 1\n",
        &Rules::sops_default(),
        &[fx.key_of("ana"), fx.key_of("ci")],
    )
    .replacen(
        "\nsops:\n",
        "\nsops:\n    future_kms:\n        - id: x\n",
        1,
    );
    fx.repo.write(path, &future);
    fx.commit("files");
    let (mut unlock, _) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    let file = status.files.iter().find(|f| f.path == path).unwrap();
    assert_eq!(
        file.state,
        FileState::NonAge {
            unchecked_syntax: false
        }
    );
    let p = plan(&fx, &mut unlock);
    let blocked: Vec<&str> = p.blocked.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(blocked, [path]);
    let err = run(&fx.repo, &mut unlock, |ctx| ops::open(ctx, path)).unwrap_err();
    assert!(matches!(err, Error::NotKlavos { .. }), "{err}");
}

/// A recipient in a file's metadata that isn't an age key would make sops
/// fail halfway through `apply`: the plan blocks the file instead.
#[test]
fn a_recipient_that_isnt_an_age_key_blocks_the_file() {
    let fx = Fx::new(&["ana", "ci"]);
    let path = "secrets/staging/a.yaml";
    fx.secret(path, &["ana", "ci"]);
    let text = fx.read(path).replacen(
        "\n    age:\n",
        "\n    age:\n        - recipient: age1notavalidkey\n          enc: |\n            -----BEGIN AGE ENCRYPTED FILE-----\n            YWdl\n            -----END AGE ENCRYPTED FILE-----\n",
        1,
    );
    assert!(text.contains("age1notavalidkey"));
    fx.repo.write(path, &text);
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.files.is_empty(), "{p:?}");
    assert_eq!(p.blocked.len(), 1, "{p:?}");
    let (blocked, reason) = &p.blocked[0];
    assert_eq!(blocked, path);
    assert!(
        reason
            .contains("lists a recipient that isn't a valid age key: fix or remove it with `sops`"),
        "{reason}"
    );
}

/// An INI file whose `[sops]` section lists a KMS key that a later
/// `[SOPS]` section seems to empty: sops still reads the KMS key, so the
/// file is never handed to it.
#[test]
fn ini_with_a_kms_key_behind_a_lookalike_section_never_reaches_sops() {
    let fx = Fx::new(&["ana", "ci"]);
    let path = "secrets/staging/app.ini";
    fx.repo.write(
        path,
        &common::secrets::sops_ini_with_hidden_kms(&[fx.key_of("ana"), fx.key_of("ci")]),
    );
    fx.commit("files");
    // A new member: without the KMS key, the file would be re-keyed.
    fx.set_members(&["ana", "ci", "ben"], &[]);
    let before = fx.read(path);

    let (mut unlock, _) = unlock_as(1);
    let status = run(&fx.repo, &mut unlock, ops::status).unwrap();
    let file = status.files.iter().find(|f| f.path == path).unwrap();
    assert_eq!(
        file.state,
        FileState::NonAge {
            unchecked_syntax: false
        }
    );

    let asked = Cell::new(0);
    let mut sops = counted(&asked);
    let p = run_with(&fx.repo, &mut unlock, &mut sops, |ctx| {
        ops::plan(ctx, false)
    })
    .unwrap();
    let blocked: Vec<&str> = p.blocked.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(blocked, [path], "{p:?}");
    assert!(p.files.is_empty(), "{p:?}");
    run_with(&fx.repo, &mut unlock, &mut sops, |ctx| {
        ops::apply(ctx, &p, false, true)
    })
    .unwrap();
    assert_eq!(asked.get(), 0, "sops was asked for");
    assert_eq!(fx.read(path), before);
}

/// A file refused only for INI syntax Klavo can't check is blocked with that
/// reason, never one that names other keys.
#[test]
fn ini_with_syntax_klavo_cant_check_is_blocked_for_that_reason() {
    let fx = Fx::new(&["ana", "ci"]);
    let path = "secrets/staging/app.ini";
    fx.repo.write(
        path,
        &common::secrets::sops_ini_with_multiline_value(&[fx.key_of("ana"), fx.key_of("ci")]),
    );
    fx.commit("files");
    fx.set_members(&["ana", "ci", "ben"], &[]);

    let (mut unlock, _) = unlock_as(1);
    let asked = Cell::new(0);
    let mut sops = counted(&asked);
    let p = run_with(&fx.repo, &mut unlock, &mut sops, |ctx| {
        ops::plan(ctx, false)
    })
    .unwrap();
    let (_, reason) = p
        .blocked
        .iter()
        .find(|(f, _)| f == path)
        .expect("not blocked");
    assert!(reason.contains("INI syntax Klavo can't check"), "{reason}");
    assert!(!reason.contains("KMS"), "{reason}");
    assert_eq!(asked.get(), 0, "sops was asked for");
}

#[test]
fn copied_file_is_flagged_in_the_plan() {
    let fx = Fx::new(&["ana", "ben"]);
    fx.secret("secrets/staging/a.yaml", &["ana", "ben"]);
    fx.secret("secrets/prod/db.yaml", &["ana"]);
    let root = fx.repo.path();
    std::fs::copy(
        root.join("secrets/prod/db.yaml"),
        root.join("secrets/staging/new.yaml"),
    )
    .unwrap();
    fx.commit("files");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.blocked.is_empty(), "{p:?}");
    let paths: Vec<&str> = p.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["secrets/staging/new.yaml"]);
    let f = &p.files[0];
    let gains: Vec<&str> = f.gains.iter().map(|a| a.who.as_str()).collect();
    assert_eq!(gains, ["ben"]);
    assert!(f.may_be_copied);
}

#[test]
fn plan_names_the_variables_a_branch_adds() {
    let fx = Fx::new(&["ana"]);
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    fx.commit("files");
    fx.repo.git(&["checkout", "-b", "feature"]);
    fx.secret_with(
        "secrets/staging/b.yaml",
        "NEW: x\n",
        &Rules::sops_default(),
        &["ana"],
    );
    fx.commit("b");

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    let v = p.var_changes.expect("a base to compare with");
    assert_eq!(v.since, "`main`");
    assert_eq!(v.groups.len(), 1, "{v:?}");
    assert_eq!(v.groups[0].group, "staging");
    assert_eq!(v.groups[0].added, ["NEW"]);
    assert!(v.groups[0].removed.is_empty());
}

#[test]
fn new_member_is_not_flagged_as_a_copy() {
    let fx = Fx::new(&["ana"]);
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    fx.secret("secrets/staging/b.yaml", &["ana"]);
    fx.commit("files");
    fx.set_members(&["ana", "ben"], &[]);

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert_eq!(p.files.len(), 2, "{p:?}");
    for f in &p.files {
        let gains: Vec<&str> = f.gains.iter().map(|a| a.who.as_str()).collect();
        assert_eq!(gains, ["ben"], "{}", f.path);
        assert!(!f.may_be_copied, "{}", f.path);
    }
}

#[test]
fn duplicate_paths_are_blocked() {
    let fx = Fx::new(&["ana"]);
    fx.secret("secrets/staging/a.yaml", &["ana"]);
    let staging = fx.repo.path().join("secrets/staging");
    std::fs::hard_link(staging.join("a.yaml"), staging.join("b.yaml")).unwrap();
    fx.commit("files");
    fx.set_members(&["ana", "ben"], &[]);

    let (mut unlock, _) = unlock_as(1);
    let p = plan(&fx, &mut unlock);
    assert!(p.files.is_empty(), "{p:?}");
    let blocked: Vec<&str> = p.blocked.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        blocked,
        ["secrets/staging/a.yaml", "secrets/staging/b.yaml"]
    );
    for (path, reason) in &p.blocked {
        assert!(reason.contains("same file on disk"), "{path}: {reason}");
    }
}
