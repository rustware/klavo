//! Which of the agents' keys is yours (design §7.3).

use super::DerivedKey;
use crate::Error;
use crate::agent::AgentKey;
use crate::config::Person;

/// A key and the agent it was found in (an index into the agents list).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundKey {
    pub agent: usize,
    pub key: AgentKey,
}

/// The outcome of looking for your key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The key `.sops.yaml` lists for `person`.
    Listed { person: String, key: FoundKey },
    /// The only usable key, not listed for anyone.
    Unlisted(FoundKey),
    /// Several usable keys, none listed: the person picks.
    Pick(Vec<FoundKey>),
    /// No usable (Ed25519) key in any agent.
    NoKeys,
}

/// Picks your key among `found`: the one `.sops.yaml` lists for you, else the
/// only Ed25519 key, else the person picks. `preferred` (a fingerprint)
/// narrows the search to that key. Keys of two listed people are refused.
pub fn choose(
    found: &[FoundKey],
    people: &[Person],
    preferred: Option<&str>,
) -> Result<Choice, Error> {
    let mut keys: Vec<&FoundKey> = Vec::new();
    for f in found.iter().filter(|f| f.key.is_ed25519()) {
        if !keys.iter().any(|k| k.key.blob == f.key.blob) {
            keys.push(f);
        }
    }
    if let Some(fp) = preferred {
        keys.retain(|k| k.key.fingerprint() == fp);
        if keys.is_empty() {
            return Err(Error::KeyNotFound {
                fingerprint: fp.to_string(),
            });
        }
    }
    let listed: Vec<(&Person, &FoundKey)> = people
        .iter()
        .filter_map(|p| {
            keys.iter()
                .find(|k| k.key.public_line() == p.ssh)
                .map(|k| (p, *k))
        })
        .collect();
    match listed.as_slice() {
        [] => {}
        [(p, k)] => {
            return Ok(Choice::Listed {
                person: p.name.clone(),
                key: (*k).clone(),
            });
        }
        several => {
            return Err(Error::KeysOfSeveralPeople {
                names: several.iter().map(|(p, _)| p.name.clone()).collect(),
            });
        }
    }
    Ok(match keys.as_slice() {
        [] => Choice::NoKeys,
        [k] => Choice::Unlisted((*k).clone()),
        many => Choice::Pick(many.iter().map(|k| (*k).clone()).collect()),
    })
}

/// Before a derived key is used for `person`, it must be the one listed for them.
pub fn verify(person: &Person, derived: &DerivedKey) -> Result<(), Error> {
    if derived.recipient == person.age && derived.ssh == person.ssh {
        Ok(())
    } else {
        Err(Error::KeyMismatch {
            name: person.name.clone(),
        })
    }
}
