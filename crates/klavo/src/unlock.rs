//! Which key unlocks the secrets, and at most one SSH key per process.

use crate::Error;
use crate::agent::Agent;
use crate::agent::discover::{Os, Unreachable, connect_all};
use crate::config::Person;
use crate::git::FormerMember;
use crate::key::{
    Choice, DerivedKey, FoundKey, Salt, choose, derive, derive_checked_with, env_identities,
    sign_proof, user_config_dir, verify,
};
use crate::prompt::Prompt;
use crate::term::clean_line;

/// Who you are: your key, and your name if `.sops.yaml` lists it.
#[derive(Clone, Debug)]
pub struct Me {
    /// `None`: the key isn't listed for anyone.
    pub name: Option<String>,
    pub key: FoundKey,
}

/// Called with the agent's index (as in [`FoundKey::agent`]) just before
/// the agent is asked to sign, which may wait for the user's approval.
pub type SignNotice = Box<dyn FnMut(usize)>;

/// The SSH key that derives: its agent index and blob.
type Source = (usize, Vec<u8>);

/// The agents and environment keys, and the one SSH key they allow.
pub struct Unlock {
    agents: Vec<Agent>,
    unreachable: Vec<Unreachable>,
    env: Vec<age::x25519::Identity>,
    machine: bool,
    /// Whether `SOPS_AGE_KEY` or `SOPS_AGE_KEY_FILE` is set.
    sops_env: bool,
    /// The SSH key that derived, once a derivation succeeded: only one
    /// derives per process.
    source: Option<Source>,
    /// What that key derived, one per salt.
    derived: Vec<DerivedKey>,
    notice: Option<SignNotice>,
}

/// The variables that hold age keys; `run` removes them from a child.
pub(crate) const ENV_VARS: [&str; 3] = ["KLAVO_AGE_KEY", "SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE"];

/// sops's own key variables: extra keys to decrypt with, next to yours.
const SOPS_VARS: [&str; 2] = ["SOPS_AGE_KEY", "SOPS_AGE_KEY_FILE"];

impl Unlock {
    pub fn new(
        agents: Vec<Agent>,
        unreachable: Vec<Unreachable>,
        env: Vec<age::x25519::Identity>,
        machine: bool,
    ) -> Unlock {
        Unlock {
            agents,
            unreachable,
            env,
            machine,
            sops_env: false,
            source: None,
            derived: Vec::new(),
            notice: None,
        }
    }

    /// Registers what to call just before every signature request.
    pub fn on_sign(&mut self, notice: SignNotice) {
        self.notice = Some(notice);
    }

    /// Marks the environment keys as coming (also) from `SOPS_AGE_KEY` or
    /// `SOPS_AGE_KEY_FILE`: without an agent key, they say who you are.
    pub fn with_sops_env(mut self, set: bool) -> Unlock {
        self.sops_env = set;
        self
    }

    /// Reads the real environment: the agents on this machine, the age keys
    /// in the environment variables and in sops's default key file. With
    /// `KLAVO_AGE_KEY` set, only the environment keys are used (machine
    /// mode): no agent is contacted at all. sops's own variables only add
    /// keys to decrypt with.
    pub fn from_environment() -> Result<Unlock, Error> {
        let var = |name: &str| std::env::var(name).ok();
        let set = |name: &str| var(name).is_some_and(|v| !v.is_empty());
        let machine = set("KLAVO_AGE_KEY");
        let sops_env = SOPS_VARS.iter().any(|name| set(name));
        let config_dir = user_config_dir(Os::current(), &var);
        let env = env_identities(&var, &|p| std::fs::read_to_string(p), config_dir.as_deref())?;
        if machine {
            return Ok(Unlock::new(vec![], vec![], env, true));
        }
        let (agents, unreachable) = connect_all();
        Ok(Unlock::new(agents, unreachable, env, false).with_sops_env(sops_env))
    }

    /// Whether only environment keys are used (`KLAVO_AGE_KEY`).
    pub fn machine(&self) -> bool {
        self.machine
    }

    /// Whether, without a key of yours in an agent, the keys from sops's
    /// variables stand in for you, as in machine mode.
    pub fn sops_env(&self) -> bool {
        self.sops_env && !self.env.is_empty()
    }

    pub fn agents(&self) -> &[Agent] {
        &self.agents
    }

    pub fn unreachable(&self) -> &[Unreachable] {
        &self.unreachable
    }

    /// Every key of every agent. Needs no approval.
    pub fn keys(&mut self) -> Result<Vec<FoundKey>, Error> {
        let mut found = Vec::new();
        for (i, agent) in self.agents.iter_mut().enumerate() {
            for key in agent.keys()? {
                found.push(FoundKey { agent: i, key });
            }
        }
        Ok(found)
    }

    /// Which key is yours, without a signature. `None` in machine mode and
    /// when no agent holds an Ed25519 key. `preferred` is a fingerprint.
    pub fn me(
        &mut self,
        people: &[Person],
        preferred: Option<&str>,
        prompt: &mut dyn Prompt,
    ) -> Result<Option<Me>, Error> {
        if self.machine {
            return Ok(None);
        }
        let found = self.keys()?;
        Ok(match choose(&found, people, preferred)? {
            Choice::Listed { person, key } => Some(Me {
                name: Some(person),
                key,
            }),
            Choice::Unlisted(key) => Some(Me { name: None, key }),
            Choice::NoKeys => None,
            Choice::Pick(keys) => {
                let i = prompt.pick_key(&keys)?;
                let key = keys.get(i).cloned().ok_or_else(|| Error::NeedsFlag {
                    flag: "--key".into(),
                })?;
                Some(Me { name: None, key })
            }
        })
    }

    /// Your age key for `salt`. The agent signs once (twice with `checked`)
    /// the first time for each salt; later calls with that salt reuse the
    /// result. Once a derivation succeeded, another SSH key is refused
    /// ([`Error::DifferentKey`]). A listed person's key must match what
    /// `people` lists for them.
    pub fn derive(
        &mut self,
        me: &Me,
        salt: &Salt,
        people: &[Person],
        checked: bool,
    ) -> Result<&DerivedKey, Error> {
        let source: Source = (me.key.agent, me.key.key.blob.clone());
        if self.source.as_ref().is_some_and(|s| *s != source) {
            return Err(Error::DifferentKey);
        }
        let cached = self.derived.iter().position(|d| &d.salt == salt);
        let at = match cached {
            Some(at) => at,
            None => {
                let agent =
                    self.agents
                        .get_mut(me.key.agent)
                        .ok_or_else(|| Error::KeyNotFound {
                            fingerprint: me.key.key.fingerprint(),
                        })?;
                let index = me.key.agent;
                let mut before_sign = || {
                    if let Some(notice) = self.notice.as_mut() {
                        notice(index);
                    }
                };
                let derived = if checked {
                    derive_checked_with(agent, &me.key.key, salt, &mut before_sign)?
                } else {
                    before_sign();
                    derive(agent, &me.key.key, salt)?
                };
                // Only a derivation that succeeded settles the key.
                self.source = Some(source);
                self.derived.push(derived);
                self.derived.len() - 1
            }
        };
        let derived = &self.derived[at];
        if let Some(person) = me
            .name
            .as_ref()
            .and_then(|n| people.iter().find(|p| &p.name == n))
        {
            verify(person, derived)?;
        }
        Ok(derived)
    }

    /// Your age key from before your entry got a new salt, to decrypt a
    /// file encrypted for `recipients` that lists it and not the age key
    /// `people` lists for you now. It is the one of the newest entry in
    /// `former` (git's history, newest first) with your SSH key, a salt and
    /// another age key than yours now; it is derived with that salt (one
    /// approval the first time) and used only if it gives that entry's age
    /// key. `None` without such an entry, when the file doesn't need it, in
    /// machine mode, when you aren't listed, and when the derivation gives
    /// another key. Never listed, proven or printed: it only decrypts.
    pub fn previous_identity(
        &mut self,
        people: &[Person],
        preferred: Option<&str>,
        former: &[FormerMember],
        recipients: &[String],
    ) -> Result<Option<age::x25519::Identity>, Error> {
        if self.machine {
            return Ok(None);
        }
        let found = self.keys()?;
        // Only a listed key: picking one would ask again.
        let Ok(Choice::Listed { person, key }) = choose(&found, people, preferred) else {
            return Ok(None);
        };
        let Some(current) = people.iter().find(|p| p.name == person) else {
            return Ok(None);
        };
        if recipients.contains(&current.age) {
            return Ok(None);
        }
        let previous = former.iter().find(|f| {
            f.ssh.as_ref() == Some(&current.ssh) && f.salt.is_some() && f.age != current.age
        });
        let Some((salt, age)) = previous
            .filter(|f| recipients.contains(&f.age))
            .and_then(|f| f.salt.clone().map(|salt| (salt, f.age.clone())))
        else {
            return Ok(None);
        };
        let me = Me {
            name: Some(person),
            key,
        };
        // Checked against the former entry below, not against `people`.
        let derived = self.derive(&me, &salt, &[], false)?;
        Ok((derived.recipient == age && derived.ssh == current.ssh)
            .then(|| derived.identity.clone()))
    }

    /// The proof that your SSH key vouches for the age key `age`. The agent
    /// signs once more (one approval).
    pub fn proof(&mut self, me: &Me, age: &str) -> Result<String, Error> {
        let agent = self
            .agents
            .get_mut(me.key.agent)
            .ok_or_else(|| Error::KeyNotFound {
                fingerprint: me.key.key.fingerprint(),
            })?;
        if let Some(notice) = self.notice.as_mut() {
            notice(me.key.agent);
        }
        sign_proof(agent, &me.key.key, age)
    }

    /// The error for "nothing can unlock", naming the agents that couldn't be reached.
    pub fn no_key(&self) -> Error {
        Error::NoKey {
            unreachable: self
                .unreachable
                .iter()
                .map(|u| format!("{}: {}", clean_line(&u.location), clean_line(&u.reason)))
                .collect(),
        }
    }

    /// The keys that can decrypt: in machine mode the environment keys;
    /// otherwise the derived key (if `people` lists your SSH key, with the
    /// salt of your entry) and then the environment keys, which hold sops's
    /// default key file. A listed entry without a salt derives nothing; it
    /// is an error only when there are no environment keys. `preferred` is
    /// the fingerprint of the SSH key to use (`--key`), if one was named.
    /// Your previous age key, for a file still encrypted only for it, is
    /// [`Unlock::previous_identity`]'s.
    pub fn identities(
        &mut self,
        people: &[Person],
        preferred: Option<&str>,
        prompt: &mut dyn Prompt,
    ) -> Result<Vec<age::x25519::Identity>, Error> {
        let mut ids = Vec::new();
        if !self.machine {
            let me = match self.me(people, preferred, prompt) {
                Ok(me) => me,
                // sops's keys can still decrypt when the agents can't say
                // which key is yours; a key you named is never skipped.
                Err(e) if self.sops_env() && !matches!(e, Error::KeyNotFound { .. }) => None,
                Err(e) => return Err(e),
            };
            if let Some(me) = me {
                let listed = me
                    .name
                    .as_ref()
                    .and_then(|n| people.iter().find(|p| &p.name == n));
                // Only your entry's salt gives your age key here.
                match listed.map(|p| (p, p.salt.clone())) {
                    Some((_, Some(salt))) => {
                        ids.push(self.derive(&me, &salt, people, false)?.identity.clone());
                    }
                    Some((person, None)) if self.env.is_empty() => {
                        return Err(Error::NoSalt {
                            name: clean_line(&person.name).into_owned(),
                        });
                    }
                    None if self.env.is_empty() => return Err(Error::NotListedHere),
                    // The environment keys may still decrypt.
                    _ => {}
                }
            }
        }
        ids.extend(self.env.iter().cloned());
        if ids.is_empty() {
            return Err(self.no_key());
        }
        Ok(ids)
    }
}
