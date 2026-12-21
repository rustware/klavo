//! A repository with two people, ana (SSH key 1) and ben (SSH key 2), and
//! the groups a test gives it, for running operations as either of them.

use age::x25519::Identity;
use klavo::Error;
use klavo::agent::{Agent, AgentKey, AgentKind};
use klavo::config::{Group, Klavo, Person, SopsYaml};
use klavo::key::{Salt, derive};
use klavo::ops::Ctx;
use klavo::prompt::NoPrompt;
use klavo::sops::LazySops;
use klavo::sops::format::{Format, Rules};
use klavo::unlock::Unlock;
use klavo::workspace::Workspace;

use super::fake_agent::{FakeAgent, proof, seeded_key};
use super::repo::TempRepo;

fn agent_key(k: &ssh_key::PrivateKey) -> AgentKey {
    AgentKey {
        blob: k.public_key().to_bytes().unwrap(),
        comment: k.comment().into(),
    }
}

fn agent(seed: u8) -> Agent {
    Agent::new(
        AgentKind::EnvSocket,
        "test".into(),
        Box::new(FakeAgent::new(vec![seeded_key(seed)])),
    )
}

/// A person whose age key comes from SSH key `seed`, and that key's
/// identity.
pub fn person(name: &str, seed: u8) -> (Person, Identity) {
    let key = seeded_key(seed);
    let mut a = agent(seed);
    let salt = Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap();
    let derived = derive(&mut a, &agent_key(&key), &salt).unwrap();
    (
        Person {
            salt: Some(salt),
            name: name.into(),
            proof: Some(proof(&key, &derived.recipient, &derived.salt)),
            ssh: derived.ssh,
            age: derived.recipient,
        },
        derived.identity,
    )
}

pub fn group(name: &str, paths: &[&str], members: &[&str]) -> Group {
    Group {
        name: name.into(),
        paths: paths.iter().map(|s| s.to_string()).collect(),
        members: members.iter().map(|s| s.to_string()).collect(),
    }
}

/// The machine ci's key, the same throughout a test run.
pub fn ci_identity() -> Identity {
    use age::secrecy::ExposeSecret;
    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    KEY.get_or_init(|| Identity::generate().to_string().expose_secret().to_string())
        .parse()
        .unwrap()
}

pub struct People {
    pub repo: TempRepo,
    pub ana: Identity,
    pub ben: Identity,
}

impl People {
    /// ana and ben, in `groups`, committed (and pushed).
    pub fn new(groups: Vec<Group>) -> People {
        People::with_personal(groups, &[])
    }

    /// [`People::new`], with personal folders at `personal`, and the
    /// machine ci when there are any.
    pub fn with_personal(groups: Vec<Group>, personal: &[&str]) -> People {
        let (ana_p, ana) = person("ana", 1);
        let (ben_p, ben) = person("ben", 2);
        let mut k = Klavo::new();
        k.add_person(ana_p).unwrap();
        k.add_person(ben_p).unwrap();
        for g in groups {
            k.add_group(g).unwrap();
        }
        if !personal.is_empty() {
            k.add_machine(klavo::config::Machine {
                name: "ci".into(),
                age: ci_identity().to_public().to_string(),
            })
            .unwrap();
            k.set_personal(personal.iter().map(|p| p.to_string()).collect())
                .unwrap();
        }
        let repo = TempRepo::new();
        repo.write(".sops.yaml", &SopsYaml::new_file(&k).unwrap());
        repo.git(&["add", "-A"]);
        repo.git(&["commit", "-m", "team"]);
        repo.git(&["push"]);
        People { repo, ana, ben }
    }

    pub fn age(&self, who: &str) -> String {
        match who {
            "ana" => self.ana.to_public().to_string(),
            "ben" => self.ben.to_public().to_string(),
            "ci" => ci_identity().to_public().to_string(),
            other => panic!("nobody named {other}"),
        }
    }

    /// `src` at `path`, encrypted by `sops` for `who` with `rules`.
    pub fn put(&self, path: &str, src: &str, rules: &Rules, who: &[&str]) {
        let keys: Vec<String> = who.iter().map(|w| self.age(w)).collect();
        let format = Format::from_path(std::path::Path::new(path));
        self.repo.write(
            path,
            &super::secrets::encrypt_for_keys(format, src, rules, &keys),
        );
    }

    pub fn commit(&self, message: &str) {
        self.repo.git(&["add", "-A"]);
        self.repo.git(&["commit", "-m", message]);
    }

    pub fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.repo.path().join(path)).unwrap()
    }

    pub fn sops_yaml(&self) -> SopsYaml {
        SopsYaml::parse(&self.read(".sops.yaml")).unwrap()
    }

    /// Runs `f` as the person with SSH key `seed` (1 is ana, 2 is ben), or,
    /// with 0, as the machine ci.
    pub fn as_<T>(
        &self,
        seed: u8,
        f: impl FnOnce(&mut Ctx) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let ws = Workspace::find(self.repo.path()).unwrap();
        let mut unlock = match seed {
            0 => Unlock::new(vec![], vec![], vec![ci_identity()], true),
            seed => Unlock::new(vec![agent(seed)], vec![], vec![], false),
        };
        let mut prompt = NoPrompt;
        let mut sops = LazySops::ready(super::sops());
        let mut ctx = Ctx {
            ws: &ws,
            unlock: &mut unlock,
            prompt: &mut prompt,
            key: None,
            now: time::OffsetDateTime::UNIX_EPOCH,
            sops: &mut sops,
        };
        f(&mut ctx)
    }
}
