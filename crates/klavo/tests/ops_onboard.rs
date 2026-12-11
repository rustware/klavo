//! `onboard` changing your own age key: the files your current age key
//! reads are re-encrypted for the new one in the same commit.

mod common;

use age::x25519::Identity;
use common::fake_agent::{Calls, FakeAgent, proof, seeded_key};
use common::repo::TempRepo;
use common::secrets::{encrypt_for_keys, encrypt_with_kms, sops_yaml, try_decrypt};
use klavo::Error;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::config::{Group, Klavo, Machine, Person, SopsYaml};
use klavo::key::{Salt, derive};
use klavo::ops::{self, Ctx};
use klavo::prompt::NoPrompt;
use klavo::sops::format::{Format, Rules};
use klavo::sops::{LazySops, SopsFailure};
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;
use std::sync::{Arc, Mutex};

type Spy = Arc<Mutex<Calls>>;

const SRC: &str = "token: abc123\n";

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

fn test_salt() -> Salt {
    Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap()
}

/// The age key the SSH key `seed` derives with `salt`.
fn derived(seed: u8, salt: &Salt) -> Identity {
    let key = seeded_key(seed);
    let (mut a, _) = agent_with(vec![key.clone()]);
    derive(&mut a, &agent_key(&key), salt).unwrap().identity
}

/// `name` with key `seed`, the test salt, its age key and a valid proof.
fn person(name: &str, seed: u8) -> (Person, Identity) {
    let key = seeded_key(seed);
    let id = derived(seed, &test_salt());
    let age = id.to_public().to_string();
    let p = Person {
        name: name.into(),
        ssh: agent_key(&key).public_line(),
        proof: Some(proof(&key, &age, &test_salt())),
        age,
        salt: Some(test_salt()),
    };
    (p, id)
}

fn pub_of(id: &Identity) -> String {
    id.to_public().to_string()
}

/// ana (key 1), ben (key 2) and the machine ci. `default`
/// (`secrets/**`) has ana and ci; `shared` (`shared/**`) has ana and ben.
struct Fx {
    repo: TempRepo,
    ana: Identity,
    ben: Identity,
    ci: Identity,
}

impl Fx {
    /// Without ben, ana is the only person.
    fn new(with_ben: bool) -> Fx {
        let (ana, ana_id) = person("ana", 1);
        let (ben, ben_id) = person("ben", 2);
        let fx = Fx {
            repo: TempRepo::new(),
            ana: ana_id,
            ben: ben_id,
            ci: Identity::generate(),
        };
        let mut k = Klavo::new();
        k.add_person(ana).unwrap();
        k.add_machine(Machine {
            name: "ci".into(),
            age: pub_of(&fx.ci),
        })
        .unwrap();
        k.add_group(Group {
            name: "default".into(),
            paths: vec!["secrets/**".into()],
            members: vec!["ana".into(), "ci".into()],
        })
        .unwrap();
        if with_ben {
            k.add_person(ben).unwrap();
            k.add_group(Group {
                name: "shared".into(),
                paths: vec!["shared/**".into()],
                members: vec!["ana".into(), "ben".into()],
            })
            .unwrap();
        }
        fx.repo.write(".sops.yaml", &sops_yaml(&k, &[]));
        fx.commit("config");
        fx
    }

    fn commit(&self, message: &str) {
        self.repo.git(&["add", "-A"]);
        self.repo.git(&["commit", "-m", message]);
    }

    fn secret(&self, path: &str, who: &[&Identity]) {
        let keys: Vec<String> = who.iter().map(|i| pub_of(i)).collect();
        self.repo.write(
            path,
            &encrypt_for_keys(Format::Yaml, SRC, &Rules::sops_default(), &keys),
        );
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.repo.path().join(path)).unwrap()
    }

    fn klavo(&self) -> Klavo {
        SopsYaml::parse(&self.read(".sops.yaml"))
            .unwrap()
            .klavo()
            .unwrap()
            .clone()
    }

    /// Changes ana's entry with `f` and commits it.
    fn edit_ana(&self, f: impl FnOnce(&mut Person)) {
        let sops = SopsYaml::parse(&self.read(".sops.yaml")).unwrap();
        let mut k = sops.klavo().unwrap().clone();
        f(&mut k.people[0]);
        self.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
        self.commit("ana's entry, by hand");
    }

    /// ana's age key as her entry lists it now, derived with its salt.
    fn ana_now(&self) -> Identity {
        let ana = self.klavo().people[0].clone();
        let id = derived(1, ana.salt.as_ref().unwrap());
        assert_eq!(pub_of(&id), ana.age);
        id
    }

    /// Whether `id` can decrypt the file, as the real `sops` says.
    fn reads(&self, path: &str, id: &Identity) -> bool {
        match try_decrypt(&self.repo.path().join(path), id) {
            Ok(text) => text == SRC,
            Err(SopsFailure::NotARecipient) => false,
            Err(e) => panic!("{e}"),
        }
    }

    fn run<T>(&self, unlock: &mut Unlock, f: impl FnOnce(&mut Ctx) -> Result<T, Error>) -> T {
        self.try_run(unlock, f).unwrap()
    }

    fn try_run<T>(
        &self,
        unlock: &mut Unlock,
        f: impl FnOnce(&mut Ctx) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let ws = Workspace::find(self.repo.path()).unwrap();
        let mut prompt = NoPrompt;
        let mut ctx = Ctx {
            ws: &ws,
            unlock,
            prompt: &mut prompt,
            key: None,
            now: time::OffsetDateTime::UNIX_EPOCH,
            sops: &mut LazySops::ready(common::sops()),
        };
        f(&mut ctx)
    }

    fn head_files(&self) -> Vec<String> {
        let mut files: Vec<String> = self
            .repo
            .git(&["show", "--name-only", "--format=", "HEAD"])
            .lines()
            .map(String::from)
            .collect();
        files.sort();
        files
    }

    fn commits_since_main(&self) -> usize {
        self.repo
            .git(&["rev-list", "--count", "main..HEAD"])
            .trim()
            .parse()
            .unwrap()
    }

    fn branch(&self) -> String {
        self.repo.git(&["branch", "--show-current"]).trim().into()
    }
}

fn ana_unlock() -> (Unlock, Spy) {
    let (a, calls) = agent_with(vec![seeded_key(1)]);
    (Unlock::new(vec![a], vec![], vec![], false), calls)
}

fn onboard(ctx: &mut Ctx, new_key: bool) -> Result<ops::Onboarded, Error> {
    ops::onboard(ctx, &[], None, false, new_key)
}

/// Solo ana asks for a new key: her files are re-encrypted for it in the
/// same commit as her entry, and she reads them with it afterwards.
#[test]
fn new_key_reencrypts_your_files_in_the_same_commit() {
    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.secret("secrets/b.yaml", &[&fx.ana, &fx.ci]);
    fx.commit("files");

    let (mut unlock, calls) = ana_unlock();
    let planned = fx.run(&mut unlock, |ctx| {
        ops::onboard_plan(ctx, &[], None, false, true, true)
    });
    let plan = planned.reencrypts().expect("ana holds her current key");
    let paths: Vec<&str> = plan.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["secrets/a.yaml", "secrets/b.yaml"]);
    let new_age = planned.klavo().people[0].age.clone();
    for f in &plan.files {
        assert_eq!(f.gains.len(), 1, "{f:?}");
        assert_eq!(f.gains[0].key, new_age);
        assert_eq!(f.gains[0].who, "ana");
        assert_eq!(f.loses.len(), 1, "{f:?}");
        assert_eq!(f.loses[0].key, pub_of(&fx.ana));
        assert_eq!(f.loses[0].who, "ana");
    }
    assert!(planned.alone().is_empty() && planned.shared().is_empty());
    // Nothing is written before it is applied.
    assert_eq!(fx.branch(), "main");
    assert!(fx.repo.git(&["status", "--porcelain"]).is_empty());

    let done = fx.run(&mut unlock, |ctx| ops::onboard_apply(ctx, planned));
    assert_eq!(done.changed.summary, "listed a new age key for ana");
    assert_eq!(done.reencrypted, ["secrets/a.yaml", "secrets/b.yaml"]);
    assert!(done.teammates.is_empty());
    // One with her listed salt, two with the new one, one for the proof.
    assert_eq!(calls.lock().unwrap().sign, 4);

    assert_eq!(fx.branch(), "klavo/onboard-ana");
    assert_eq!(fx.commits_since_main(), 1);
    assert_eq!(
        fx.head_files(),
        [".sops.yaml", "secrets/a.yaml", "secrets/b.yaml"]
    );
    let new_id = fx.ana_now();
    assert_eq!(pub_of(&new_id), new_age);
    for path in ["secrets/a.yaml", "secrets/b.yaml"] {
        assert!(fx.reads(path, &new_id), "{path}");
        assert!(fx.reads(path, &fx.ci), "{path}");
        assert!(!fx.reads(path, &fx.ana), "{path}");
    }

    // With the new key, nothing is left to re-encrypt and nothing is
    // unreadable to her.
    let (mut unlock, calls) = ana_unlock();
    let p = fx.run(&mut unlock, |ctx| ops::plan(ctx, false));
    assert!(p.files.is_empty() && p.unreadable.is_empty(), "{p:?}");
    assert_eq!(calls.lock().unwrap().sign, 0);
}

/// A symlinked file in a group is refused, as sync does; a new key still
/// goes through and leaves the link and its target alone.
#[cfg(unix)]
#[test]
fn a_symlinked_group_file_does_not_stop_a_new_key() {
    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.secret("elsewhere/real.yaml", &[&fx.ana, &fx.ci]);
    std::os::unix::fs::symlink(
        "../elsewhere/real.yaml",
        fx.repo.path().join("secrets/link.yaml"),
    )
    .unwrap();
    fx.commit("files");
    let target = fx.read("elsewhere/real.yaml");

    let (mut unlock, _calls) = ana_unlock();
    let done = fx.run(&mut unlock, |ctx| onboard(ctx, true));
    assert_eq!(done.reencrypted, ["secrets/a.yaml"]);

    let link = fx.repo.path().join("secrets/link.yaml");
    assert!(link.symlink_metadata().unwrap().is_symlink());
    assert_eq!(
        std::fs::read_link(&link).unwrap().to_str(),
        Some("../elsewhere/real.yaml")
    );
    assert_eq!(fx.read("elsewhere/real.yaml"), target);
}

/// The repair Klavo's errors recommend for an entry without a valid proof:
/// onboarding lists a new age key and re-encrypts the files in one go.
#[test]
fn entry_without_its_proof_gets_a_new_key_and_reencrypts() {
    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.commit("files");
    fx.edit_ana(|ana| ana.proof = None);

    let (mut unlock, calls) = ana_unlock();
    let done = fx.run(&mut unlock, |ctx| onboard(ctx, false));
    assert_eq!(done.changed.summary, "listed a new age key for ana");
    assert_eq!(done.reencrypted, ["secrets/a.yaml"]);
    assert_eq!(calls.lock().unwrap().sign, 4);
    let ana = fx.klavo().people[0].clone();
    assert!(ana.proven(), "{ana:?}");
    assert_ne!(ana.age, pub_of(&fx.ana));
    assert_eq!(fx.head_files(), [".sops.yaml", "secrets/a.yaml"]);
    assert!(fx.reads("secrets/a.yaml", &fx.ana_now()));
    assert!(!fx.reads("secrets/a.yaml", &fx.ana));
}

/// Without a salt, ana's current age key can't be derived: in a group
/// where she is the only person, nobody can re-encrypt the files for her
/// new key. The plan says so before anything is written.
#[test]
fn no_salt_in_a_solo_repo_is_flagged_before_anything_is_written() {
    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.commit("files");
    fx.edit_ana(|ana| ana.salt = None);

    let (mut unlock, calls) = ana_unlock();
    let planned = fx.run(&mut unlock, |ctx| {
        ops::onboard_plan(ctx, &[], None, false, false, true)
    });
    assert!(planned.reencrypts().is_none());
    assert_eq!(planned.alone(), ["default"]);
    assert!(planned.shared().is_empty());
    // Two to derive a new key (checked), one for its proof.
    assert_eq!(calls.lock().unwrap().sign, 3);
    assert_eq!(fx.branch(), "main");
    assert!(fx.repo.git(&["status", "--porcelain"]).is_empty());
}

/// With a second person in the group, the files can still be re-encrypted
/// for ana's new key: by a teammate's sync on the branch.
#[test]
fn without_your_current_key_a_teammate_syncs() {
    let fx = Fx::new(true);
    fx.secret("shared/a.yaml", &[&fx.ana, &fx.ben]);
    fx.commit("files");
    fx.edit_ana(|ana| ana.salt = None);

    let (mut unlock, _) = ana_unlock();
    let planned = fx.run(&mut unlock, |ctx| {
        ops::onboard_plan(ctx, &[], None, false, false, true)
    });
    assert!(planned.reencrypts().is_none());
    assert!(planned.alone().is_empty(), "{:?}", planned.alone());
    assert_eq!(planned.shared(), ["shared"]);
    let done = fx.run(&mut unlock, |ctx| ops::onboard_apply(ctx, planned));
    assert_eq!(done.teammates, ["shared"]);
    assert!(done.reencrypted.is_empty());
    let (said, _) = klavo::cli::render::onboarded(&done);
    assert!(
        said.contains(
            "Ask a teammate in shared to run `klavo sync` on this branch: it re-encrypts the files for your new age key."
        ),
        "{said}"
    );
    assert_eq!(fx.head_files(), [".sops.yaml"]);

    // ben's sync on the branch re-encrypts the file for ana's new key.
    let (b, _) = agent_with(vec![seeded_key(2)]);
    let mut bens = Unlock::new(vec![b], vec![], vec![], false);
    let p = fx.run(&mut bens, |ctx| ops::plan(ctx, false));
    fx.run(&mut bens, |ctx| ops::apply(ctx, &p, false, false));
    assert!(fx.reads("shared/a.yaml", &fx.ana_now()));
}

/// A salt edited by hand doesn't give the age key ana's entry lists, so she
/// doesn't hold it, even though git's history has the right salt: Klavo
/// never looks there.
#[test]
fn an_edited_salt_is_not_your_current_key_and_history_is_not_read() {
    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.commit("files");
    fx.edit_ana(|ana| ana.salt = Some(Salt::generate()));

    let (mut unlock, calls) = ana_unlock();
    let planned = fx.run(&mut unlock, |ctx| {
        ops::onboard_plan(ctx, &[], None, false, false, true)
    });
    assert!(planned.reencrypts().is_none());
    assert_eq!(planned.alone(), ["default"]);
    // One with the edited salt (not her key), two for a new key, one proof.
    assert_eq!(calls.lock().unwrap().sign, 4);
}

/// Re-encrypting won't give a person whose entry isn't valid access to a
/// file that doesn't list their age key yet: checked before anything is
/// written.
#[test]
fn reencrypting_for_another_unproven_entry_stops_onboard_before_writing() {
    let fx = Fx::new(true);
    // Only ana's key so far: ben, a member of `shared`, would gain access.
    fx.secret("shared/a.yaml", &[&fx.ana]);
    fx.commit("files");
    let sops = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
    let mut k = sops.klavo().unwrap().clone();
    k.people[1].proof = None;
    fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
    fx.commit("ben without a proof");
    let before = fx.read(".sops.yaml");

    let (mut unlock, calls) = ana_unlock();
    let err = fx
        .try_run(&mut unlock, |ctx| onboard(ctx, true))
        .unwrap_err();
    match &err {
        Error::Unproven { names } => assert_eq!(names, &["ben"]),
        other => panic!("expected Unproven, got {other:?}"),
    }
    assert_eq!(calls.lock().unwrap().sign, 4);
    assert_eq!(fx.read(".sops.yaml"), before);
    assert_eq!(fx.branch(), "main");
}

/// Two people whose entries lost their proofs, and whose salts still give
/// their listed keys, don't block each other: a file that already lists
/// the other's key gives them nothing new. Each onboard re-encrypts that
/// person's own files.
#[test]
fn two_unproven_people_who_hold_their_keys_each_onboard() {
    let fx = Fx::new(true);
    fx.secret("shared/a.yaml", &[&fx.ana, &fx.ben]);
    fx.commit("files");
    let sops = SopsYaml::parse(&fx.read(".sops.yaml")).unwrap();
    let mut k = sops.klavo().unwrap().clone();
    k.people[0].proof = None;
    k.people[1].proof = None;
    fx.repo.write(".sops.yaml", &sops.with_klavo(&k).unwrap());
    fx.commit("both without a proof");

    let (mut unlock, _) = ana_unlock();
    let done = fx.run(&mut unlock, |ctx| onboard(ctx, false));
    assert_eq!(done.changed.summary, "listed a new age key for ana");
    assert_eq!(done.reencrypted, ["shared/a.yaml"]);

    // ben, on ana's branch.
    let (b, _) = agent_with(vec![seeded_key(2)]);
    let mut bens = Unlock::new(vec![b], vec![], vec![], false);
    let done = fx.run(&mut bens, |ctx| onboard(ctx, false));
    assert_eq!(done.changed.summary, "listed a new age key for ben");
    assert_eq!(done.reencrypted, ["shared/a.yaml"]);

    let k = fx.klavo();
    assert!(k.unproven().is_empty(), "{:?}", k.unproven());
    let ben = k.people[1].clone();
    let ben_now = derived(2, ben.salt.as_ref().unwrap());
    assert_eq!(pub_of(&ben_now), ben.age);
    assert!(fx.reads("shared/a.yaml", &fx.ana_now()));
    assert!(fx.reads("shared/a.yaml", &ben_now));
    assert!(!fx.reads("shared/a.yaml", &fx.ana));
    assert!(!fx.reads("shared/a.yaml", &fx.ben));
}

/// A file only ana's current key reads, that sync can't re-encrypt (here:
/// also encrypted for KMS), would be left unreadable: onboard changes
/// nothing and names it.
#[test]
fn a_file_that_cant_be_reencrypted_stops_onboard_before_writing() {
    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.repo.write(
        "secrets/kms.yaml",
        &encrypt_with_kms(SRC, &[&fx.ana, &fx.ci]),
    );
    fx.commit("files");
    let before = fx.read(".sops.yaml");
    let a_before = fx.read("secrets/a.yaml");

    let (mut unlock, _) = ana_unlock();
    let err = fx
        .try_run(&mut unlock, |ctx| onboard(ctx, true))
        .unwrap_err();
    match &err {
        Error::WouldStrand { files } => {
            assert_eq!(files.len(), 1, "{files:?}");
            assert_eq!(files[0].0, "secrets/kms.yaml");
            assert!(files[0].1.contains("KMS"), "{files:?}");
        }
        other => panic!("expected WouldStrand, got {other:?}"),
    }
    let text = err.to_string();
    assert!(text.contains("secrets/kms.yaml"), "{text}");
    assert!(text.contains("Nothing was changed"), "{text}");
    assert_eq!(fx.read(".sops.yaml"), before);
    assert_eq!(fx.read("secrets/a.yaml"), a_before);
    assert_eq!(fx.branch(), "main");
}

/// Joining as a newcomer, or keeping a valid entry, re-encrypts nothing.
#[test]
fn newcomers_and_kept_entries_reencrypt_nothing() {
    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.commit("files");

    let (b, calls) = agent_with(vec![seeded_key(2)]);
    let mut bens = Unlock::new(vec![b], vec![], vec![], false);
    let done = fx.run(&mut bens, |ctx| {
        ops::onboard(ctx, &["default".to_string()], Some("ben"), true, false)
    });
    assert_eq!(done.changed.summary, "added ben in default");
    assert!(done.reencrypted.is_empty() && done.teammates.is_empty());
    assert_eq!(calls.lock().unwrap().sign, 3);
    fx.repo.git(&["checkout", "--", ".sops.yaml"]);

    let (mut unlock, calls) = ana_unlock();
    let err = fx
        .try_run(&mut unlock, |ctx| onboard(ctx, false))
        .unwrap_err();
    assert!(matches!(err, Error::NothingToDo { .. }), "{err}");
    assert_eq!(calls.lock().unwrap().sign, 2);
}

/// The question names everyone the re-encryption gives access to, not
/// only your new key.
#[test]
fn the_question_names_who_else_gains_access() {
    let fx = Fx::new(true);
    fx.secret("shared/a.yaml", &[&fx.ana]);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.commit("files");
    let (mut unlock, _) = ana_unlock();
    let planned = fx.run(&mut unlock, |ctx| {
        ops::onboard_plan(ctx, &[], None, false, true, true)
    });
    let question = klavo::cli::render::onboard_question(&planned);
    assert_eq!(
        question,
        "List your new age key and re-encrypt 2 files for it and for ben?"
    );

    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.commit("files");
    let (mut unlock, _) = ana_unlock();
    let planned = fx.run(&mut unlock, |ctx| {
        ops::onboard_plan(ctx, &[], None, false, true, true)
    });
    assert_eq!(
        klavo::cli::render::onboard_question(&planned),
        "List your new age key and re-encrypt 1 file for it?"
    );
}

/// Without a terminal and without `--yes`, a question that is sure to
/// come is refused as soon as it is known: after deriving your current key
/// when you hold it, before any approval when your entry has no salt. The
/// refusal says what `--yes` would agree to.
#[test]
fn without_yes_a_sure_question_is_refused_early() {
    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.commit("files");
    let (mut unlock, calls) = ana_unlock();
    let err = fx
        .try_run(&mut unlock, |ctx| {
            ops::onboard_plan(ctx, &[], None, false, true, false)
        })
        .unwrap_err();
    match &err {
        Error::OnboardNeedsYes {
            name,
            reencrypt,
            alone,
            outside,
        } => {
            assert_eq!(name, "ana");
            assert_eq!(*reencrypt, 1);
            assert!(alone.is_empty() && outside.is_empty());
        }
        other => panic!("expected OnboardNeedsYes, got {other:?}"),
    }
    let text = err.to_string();
    assert!(
        text.contains("would list a new age key for ana and re-encrypt 1 file"),
        "{text}"
    );
    assert!(text.contains("--yes"), "{text}");
    assert_eq!(calls.lock().unwrap().sign, 1);

    fx.edit_ana(|ana| ana.salt = None);
    let (mut unlock, calls) = ana_unlock();
    let err = fx
        .try_run(&mut unlock, |ctx| {
            ops::onboard_plan(ctx, &[], None, false, false, false)
        })
        .unwrap_err();
    match &err {
        Error::OnboardNeedsYes {
            reencrypt, alone, ..
        } => {
            assert_eq!(*reencrypt, 0);
            assert_eq!(alone, &["default"]);
        }
        other => panic!("expected OnboardNeedsYes, got {other:?}"),
    }
    let text = err.to_string();
    assert!(text.contains("only person in default"), "{text}");
    assert!(text.contains("unreadable"), "{text}");
    assert_eq!(calls.lock().unwrap().sign, 0);
    assert_eq!(fx.branch(), "main");
}

/// A file outside Klavo's groups that lists your current age key isn't
/// re-encrypted: the plan names it, so it can be asked about.
#[test]
fn files_outside_the_groups_that_list_your_key_are_named() {
    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.secret("other/b.yaml", &[&fx.ana]);
    fx.commit("files");
    let (mut unlock, _) = ana_unlock();
    let planned = fx.run(&mut unlock, |ctx| {
        ops::onboard_plan(ctx, &[], None, false, true, true)
    });
    assert_eq!(planned.outside(), ["other/b.yaml"]);
    let warning = klavo::cli::render::onboard_outside(planned.outside());
    assert!(warning.contains("other/b.yaml"), "{warning}");

    // Without `--yes`, that alone is a question.
    let fx = Fx::new(false);
    fx.secret("other/b.yaml", &[&fx.ana]);
    fx.commit("files");
    let (mut unlock, calls) = ana_unlock();
    let err = fx
        .try_run(&mut unlock, |ctx| {
            ops::onboard_plan(ctx, &[], None, false, true, false)
        })
        .unwrap_err();
    match &err {
        Error::OnboardNeedsYes { outside, .. } => assert_eq!(outside, &["other/b.yaml"]),
        other => panic!("expected OnboardNeedsYes, got {other:?}"),
    }
    let text = err.to_string();
    assert!(text.contains("1 file outside Klavo's groups"), "{text}");
    assert!(text.contains("other/b.yaml"), "{text}");
    assert_eq!(calls.lock().unwrap().sign, 1);
}

/// Files an earlier sync re-encrypted and didn't commit are `sync`'s to
/// commit: onboard says so and changes nothing.
#[test]
fn leftovers_of_an_earlier_sync_stop_onboard() {
    let fx = Fx::new(false);
    // Missing ci: needs a sync, which re-encrypts without committing.
    fx.secret("secrets/a.yaml", &[&fx.ana]);
    fx.commit("files");
    let (mut unlock, _) = ana_unlock();
    let p = fx.run(&mut unlock, |ctx| ops::plan(ctx, true));
    fx.run(&mut unlock, |ctx| ops::apply(ctx, &p, false, true));
    let left = fx.read("secrets/a.yaml");

    let (mut unlock, _) = ana_unlock();
    let err = fx
        .try_run(&mut unlock, |ctx| onboard(ctx, true))
        .unwrap_err();
    match &err {
        Error::SyncLeftovers { files } => assert_eq!(files, &["secrets/a.yaml"]),
        other => panic!("expected SyncLeftovers, got {other:?}"),
    }
    assert!(err.to_string().contains("git commit"), "{err}");
    assert_eq!(fx.read("secrets/a.yaml"), left);
    assert_eq!(fx.branch(), "main");
}

/// `.sops.yaml` or the files changing between the plan and its apply stops
/// the apply before anything is written.
#[test]
fn a_change_after_the_plan_stops_the_apply() {
    let fx = Fx::new(false);
    fx.secret("secrets/a.yaml", &[&fx.ana, &fx.ci]);
    fx.commit("files");
    let (mut unlock, _) = ana_unlock();
    let planned = fx.run(&mut unlock, |ctx| {
        ops::onboard_plan(ctx, &[], None, false, true, true)
    });
    let edited = format!("{}# edited\n", fx.read(".sops.yaml"));
    fx.repo.write(".sops.yaml", &edited);
    let err = fx
        .try_run(&mut unlock, |ctx| ops::onboard_apply(ctx, planned))
        .unwrap_err();
    assert!(matches!(err, Error::PlanChanged), "{err}");
    assert_eq!(fx.read(".sops.yaml"), edited);
    fx.repo.git(&["checkout", "--", ".sops.yaml"]);

    let planned = fx.run(&mut unlock, |ctx| {
        ops::onboard_plan(ctx, &[], None, false, true, true)
    });
    fx.secret("secrets/b.yaml", &[&fx.ana, &fx.ci]);
    let a_before = fx.read("secrets/a.yaml");
    let err = fx
        .try_run(&mut unlock, |ctx| ops::onboard_apply(ctx, planned))
        .unwrap_err();
    assert!(matches!(err, Error::PlanChanged), "{err}");
    assert_eq!(fx.read("secrets/a.yaml"), a_before);
    assert_eq!(fx.branch(), "main");
}

/// A write that fails midway puts back the files already written and
/// leaves `.sops.yaml` as it was.
#[cfg(unix)]
#[test]
fn a_failed_write_puts_back_what_was_written() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new(false);
    fx.secret("secrets/a/x.yaml", &[&fx.ana, &fx.ci]);
    fx.secret("secrets/b/y.yaml", &[&fx.ana, &fx.ci]);
    fx.commit("files");
    let before = fx.read(".sops.yaml");
    let x_before = fx.read("secrets/a/x.yaml");
    let (mut unlock, _) = ana_unlock();
    let planned = fx.run(&mut unlock, |ctx| {
        ops::onboard_plan(ctx, &[], None, false, true, true)
    });
    let locked = fx.repo.path().join("secrets/b");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();
    let result = fx.try_run(&mut unlock, |ctx| ops::onboard_apply(ctx, planned));
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    match result.unwrap_err() {
        Error::OnboardStopped { failed, left, .. } => {
            assert_eq!(failed, "secrets/b/y.yaml");
            assert!(left.is_empty(), "{left:?}");
        }
        other => panic!("expected OnboardStopped, got {other:?}"),
    }
    assert_eq!(fx.read("secrets/a/x.yaml"), x_before);
    assert_eq!(fx.read(".sops.yaml"), before);
    assert_eq!(fx.branch(), "main");
}
