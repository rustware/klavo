//! The `klavo:` section of `.sops.yaml`: people, machines and groups.

use super::glob::{glob_to_regex, globs_overlap};
use crate::{Error, suggest};
use std::str::FromStr;

/// A person: their SSH public key, the age key derived from it, and the
/// proof that the SSH key vouches for the age key and the salt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub name: String,
    /// `ssh-ed25519 AAAA…`, without a comment.
    pub ssh: String,
    /// `age1…`
    pub age: String,
    /// The SSH key's signature of the age key, as one line of base64 (see
    /// [`crate::key::sign_proof`]). `None` when the entry has none.
    pub proof: Option<String>,
    /// The random salt of the entry. `None` when the entry has none.
    pub salt: Option<crate::key::Salt>,
}

impl Person {
    /// Whether the entry has a salt and its proof is the SSH key's
    /// signature of its age key and that salt.
    pub fn proven(&self) -> bool {
        match (&self.salt, self.proof.as_deref()) {
            (Some(salt), Some(proof)) => {
                crate::key::verify_proof(&self.ssh, &self.age, salt, proof)
            }
            _ => false,
        }
    }
}

/// A machine (CI, a cluster): a plain age key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Machine {
    pub name: String,
    pub age: String,
}

/// Files matching `paths` are encrypted for `members` (people and machines).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub paths: Vec<String>,
    pub members: Vec<String>,
}

/// The whole `klavo:` section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Klavo {
    pub version: u32,
    pub people: Vec<Person>,
    pub machines: Vec<Machine>,
    pub groups: Vec<Group>,
}

/// Two groups that would both claim a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Overlap {
    /// The file claimed by both; `None` when found from the patterns alone.
    pub file: Option<String>,
    pub groups: (String, String),
}

impl Default for Klavo {
    fn default() -> Klavo {
        Klavo::new()
    }
}

/// `[a-z][a-z0-9_-]{0,31}`, and not a word YAML reads as something other
/// than text: names are written unquoted, so they must read back as names.
pub(crate) fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && !matches!(name, "null" | "true" | "false")
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
}

pub(crate) fn check_age(name: &str, age: &str) -> Result<(), Error> {
    age::x25519::Recipient::from_str(age)
        .map(|_| ())
        .map_err(|_| Error::BadKey {
            name: name.into(),
            reason: "its age key isn't a valid age public key (age1…)".into(),
        })
}

pub(crate) fn check_ssh(name: &str, ssh: &str) -> Result<(), Error> {
    let bad = |reason: &str| Error::BadKey {
        name: name.into(),
        reason: reason.into(),
    };
    let key = ssh_key::PublicKey::from_openssh(ssh)
        .map_err(|_| bad("its SSH key isn't a valid public key"))?;
    if key.algorithm() != ssh_key::Algorithm::Ed25519 {
        return Err(bad("its SSH key isn't an Ed25519 key"));
    }
    if key.to_openssh().ok().as_deref() != Some(ssh) {
        return Err(bad(
            "its SSH key must be written as `ssh-ed25519 AAAA…`, without a comment",
        ));
    }
    Ok(())
}

impl Group {
    fn regexes(&self) -> Vec<regex::Regex> {
        self.paths
            .iter()
            .filter_map(|p| glob_to_regex(p).ok())
            .filter_map(|r| regex::Regex::new(&r).ok())
            .collect()
    }

    fn matches(&self, path: &str) -> bool {
        self.regexes().iter().any(|r| r.is_match(path))
    }
}

impl Klavo {
    /// An empty section, version 1.
    pub fn new() -> Klavo {
        Klavo {
            version: 1,
            people: Vec::new(),
            machines: Vec::new(),
            groups: Vec::new(),
        }
    }

    fn member_names(&self) -> impl Iterator<Item = &str> {
        self.people
            .iter()
            .map(|p| p.name.as_str())
            .chain(self.machines.iter().map(|m| m.name.as_str()))
    }

    fn is_member_name(&self, name: &str) -> bool {
        self.member_names().any(|n| n == name)
    }

    fn unknown_member(&self, name: &str) -> Error {
        Error::UnknownMember {
            name: crate::term::clean_line(name).into_owned(),
            did_you_mean: suggest::closest(name, self.member_names()).map(String::from),
        }
    }

    fn group_index(&self, name: &str) -> Result<usize, Error> {
        self.groups
            .iter()
            .position(|g| g.name == name)
            .ok_or_else(|| Error::UnknownGroup {
                name: crate::term::clean_line(name).into_owned(),
                did_you_mean: suggest::closest(name, self.groups.iter().map(|g| g.name.as_str()))
                    .map(String::from),
            })
    }

    fn age_of(&self, name: &str) -> Option<&str> {
        self.people
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.age.as_str())
            .or_else(|| {
                self.machines
                    .iter()
                    .find(|m| m.name == name)
                    .map(|m| m.age.as_str())
            })
    }

    /// Checks the whole section: the version, every name and key, and every
    /// group's members and paths, including that no two groups' paths
    /// overlap.
    pub fn validate(&self) -> Result<(), Error> {
        self.validate_entries()?;
        if let Some(o) = self.pattern_overlaps()?.into_iter().next() {
            return Err(Error::GroupsOverlap {
                a: o.groups.0,
                b: o.groups.1,
                file: None,
            });
        }
        Ok(())
    }

    /// Everything [`Klavo::validate`] checks but whether groups' paths
    /// overlap.
    pub(crate) fn validate_entries(&self) -> Result<(), Error> {
        if self.version != 1 {
            return Err(Error::UnsupportedVersion {
                found: self.version,
            });
        }
        let mut names: Vec<&str> = Vec::new();
        for name in self.member_names() {
            if !valid_name(name) {
                return Err(Error::BadName {
                    name: crate::term::clean_line(name).into_owned(),
                });
            }
            if names.contains(&name) {
                return Err(Error::DuplicateName { name: name.into() });
            }
            names.push(name);
        }
        let mut ages: Vec<(&str, &str)> = Vec::new();
        let mut sshs: Vec<(&str, &str)> = Vec::new();
        let dup = |list: &[(&str, &str)], key: &str, name: &str| -> Result<(), Error> {
            match list.iter().find(|(_, k)| *k == key) {
                Some((other, _)) => Err(Error::DuplicateKey {
                    name: name.into(),
                    other: (*other).into(),
                }),
                None => Ok(()),
            }
        };
        for p in &self.people {
            check_ssh(&p.name, &p.ssh)?;
            check_age(&p.name, &p.age)?;
            dup(&sshs, &p.ssh, &p.name)?;
            dup(&ages, &p.age, &p.name)?;
            sshs.push((&p.name, &p.ssh));
            ages.push((&p.name, &p.age));
        }
        for m in &self.machines {
            check_age(&m.name, &m.age)?;
            dup(&ages, &m.age, &m.name)?;
            ages.push((&m.name, &m.age));
        }
        let mut group_names: Vec<&str> = Vec::new();
        for g in &self.groups {
            if !valid_name(&g.name) {
                return Err(Error::BadName {
                    name: crate::term::clean_line(&g.name).into_owned(),
                });
            }
            if group_names.contains(&g.name.as_str()) {
                return Err(Error::DuplicateName {
                    name: g.name.clone(),
                });
            }
            group_names.push(&g.name);
            if g.members.is_empty() {
                return Err(Error::EmptyGroup {
                    group: g.name.clone(),
                });
            }
            if g.paths.is_empty() {
                return Err(Error::NoPaths {
                    group: g.name.clone(),
                });
            }
            for p in &g.paths {
                glob_to_regex(p)?;
            }
            for (i, m) in g.members.iter().enumerate() {
                if !self.is_member_name(m) {
                    return Err(self.unknown_member(m));
                }
                if g.members[..i].contains(m) {
                    return Err(Error::AlreadyMember {
                        name: m.clone(),
                        group: g.name.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Pairs of groups whose patterns can claim the same file.
    fn pattern_overlaps(&self) -> Result<Vec<Overlap>, Error> {
        let mut out = Vec::new();
        for (i, a) in self.groups.iter().enumerate() {
            for b in &self.groups[i + 1..] {
                let mut hit = false;
                for p in &a.paths {
                    for q in &b.paths {
                        hit = hit || globs_overlap(p, q)?;
                    }
                }
                if hit {
                    out.push(Overlap {
                        file: None,
                        groups: (a.name.clone(), b.name.clone()),
                    });
                }
            }
        }
        Ok(out)
    }

    /// Applies `change` to a copy and keeps it only if the result is valid.
    fn update<T>(
        &mut self,
        change: impl FnOnce(&mut Klavo) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut next = self.clone();
        let out = change(&mut next)?;
        next.validate()?;
        *self = next;
        Ok(out)
    }

    pub fn add_person(&mut self, p: Person) -> Result<(), Error> {
        self.update(|k| {
            k.people.push(p);
            Ok(())
        })
    }

    /// Gives an existing person new keys and proof; their groups stay.
    pub fn set_person_keys(
        &mut self,
        name: &str,
        ssh: String,
        age: String,
        salt: crate::key::Salt,
        proof: Option<String>,
    ) -> Result<(), Error> {
        self.update(|k| {
            let Some(i) = k.people.iter().position(|p| p.name == name) else {
                return Err(Error::UnknownMember {
                    name: crate::term::clean_line(name).into_owned(),
                    did_you_mean: suggest::closest(name, k.people.iter().map(|p| p.name.as_str()))
                        .map(String::from),
                });
            };
            k.people[i].ssh = ssh;
            k.people[i].age = age;
            k.people[i].salt = Some(salt);
            k.people[i].proof = proof;
            Ok(())
        })
    }

    pub fn add_machine(&mut self, m: Machine) -> Result<(), Error> {
        self.update(|k| {
            k.machines.push(m);
            Ok(())
        })
    }

    /// Removes a person or machine from everything. Returns the groups they
    /// were in. Refused if they're the last member of a group.
    pub fn remove_member(&mut self, name: &str) -> Result<Vec<String>, Error> {
        self.update(|k| {
            if !k.is_member_name(name) {
                return Err(k.unknown_member(name));
            }
            let mut left = Vec::new();
            for g in &mut k.groups {
                if g.members.iter().any(|m| m == name) {
                    if g.members.len() == 1 {
                        return Err(Error::LastMember {
                            name: name.into(),
                            group: g.name.clone(),
                        });
                    }
                    g.members.retain(|m| m != name);
                    left.push(g.name.clone());
                }
            }
            k.people.retain(|p| p.name != name);
            k.machines.retain(|m| m.name != name);
            Ok(left)
        })
    }

    pub fn grant(&mut self, name: &str, group: &str) -> Result<(), Error> {
        self.update(|k| {
            if !k.is_member_name(name) {
                return Err(k.unknown_member(name));
            }
            let g = k.group_index(group)?;
            if k.groups[g].members.iter().any(|m| m == name) {
                return Err(Error::AlreadyMember {
                    name: name.into(),
                    group: group.into(),
                });
            }
            k.groups[g].members.push(name.into());
            Ok(())
        })
    }

    pub fn revoke(&mut self, name: &str, group: &str) -> Result<(), Error> {
        self.update(|k| {
            let g = k.group_index(group)?;
            let members = &mut k.groups[g].members;
            if !members.iter().any(|m| m == name) {
                return Err(Error::NotMember {
                    name: name.into(),
                    group: group.into(),
                });
            }
            if members.len() == 1 {
                return Err(Error::LastMember {
                    name: name.into(),
                    group: group.into(),
                });
            }
            members.retain(|m| m != name);
            Ok(())
        })
    }

    pub fn add_group(&mut self, g: Group) -> Result<(), Error> {
        self.update(|k| {
            k.groups.push(g);
            Ok(())
        })
    }

    pub fn set_group_paths(&mut self, group: &str, paths: Vec<String>) -> Result<(), Error> {
        self.update(|k| {
            let g = k.group_index(group)?;
            k.groups[g].paths = paths;
            Ok(())
        })
    }

    pub fn remove_group(&mut self, group: &str) -> Result<(), Error> {
        self.update(|k| {
            let g = k.group_index(group)?;
            k.groups.remove(g);
            Ok(())
        })
    }

    /// The people whose entry has no salt or no valid proof, in order.
    pub fn unproven(&self) -> Vec<String> {
        self.people
            .iter()
            .filter(|p| !p.proven())
            .map(|p| p.name.clone())
            .collect()
    }

    /// The members of `group` who are people and whose entry has no salt or
    /// no valid proof, in member order. Machines have neither.
    pub fn unproven_in(&self, group: &str) -> Vec<String> {
        let Some(g) = self.groups.iter().find(|g| g.name == group) else {
            return Vec::new();
        };
        g.members
            .iter()
            .filter(|m| self.people.iter().any(|p| &p.name == *m && !p.proven()))
            .cloned()
            .collect()
    }

    /// The age keys of a group's members, in member order.
    pub fn recipients(&self, group: &str) -> Vec<String> {
        self.groups
            .iter()
            .find(|g| g.name == group)
            .map(|g| {
                g.members
                    .iter()
                    .filter_map(|m| self.age_of(m).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The group a `/`-separated, repository-relative path belongs to.
    pub fn group_for(&self, path: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.matches(path))
    }

    /// Pairs of groups that both claim a file: from `files`, and from the
    /// patterns alone.
    pub fn overlaps(&self, files: &[String]) -> Vec<Overlap> {
        let mut out = Vec::new();
        for f in files {
            let hits: Vec<&Group> = self.groups.iter().filter(|g| g.matches(f)).collect();
            if let [a, b, ..] = hits.as_slice() {
                out.push(Overlap {
                    file: Some(f.clone()),
                    groups: (a.name.clone(), b.name.clone()),
                });
            }
        }
        // A valid model has no pattern overlaps; an invalid glob has none
        // to report here (validation refuses it).
        out.extend(self.pattern_overlaps().unwrap_or_default());
        out
    }
}
