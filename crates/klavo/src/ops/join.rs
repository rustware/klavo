//! Setting up and joining: `init`, `onboard`, `whoami`, `add`, and `key`.

use std::fmt;

use super::Ctx;
use super::config_change::{
    ChangeMeta, Changed, SOPS_YAML, change_config, current_klavo, ensure_clean, write_and_publish,
};
use crate::Error;
use crate::agent::AgentKind;
use crate::agent::discover::Unreachable;
use crate::config::{Group, Klavo, Person, SopsYaml};
use crate::config::{check_age, check_ssh, valid_name};
use crate::key::{FoundKey, Salt, verify_proof};
use crate::term::clean_line;
use crate::unlock::Me;

const README_PATH: &str = "secrets/README.md";
const README: &str = "# Secrets

The files in this directory are encrypted with [SOPS](https://github.com/getsops/sops). Who can read them is set in `.sops.yaml` and managed with [Klavo](https://klavo.dev).

- Install Klavo: `npm i -g klavo` or `cargo install klavo`.
- Get access: run `klavo onboard` and open the pull request it links to. Someone who already has access finishes it with `klavo sync`.
- Run your app with these secrets: `klavo run -- <command>`.
";

/// A name made from the user name: lowercase, anything else becomes `-`.
fn default_name_from(user: Option<&str>) -> Option<String> {
    let name: String = user?
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    valid_name(&name).then_some(name)
}

/// The name to use: the one given, else your listed one, else one made
/// from the user name.
fn pick_name(
    given: Option<&str>,
    listed: Option<&str>,
    user: Option<&str>,
) -> Result<String, Error> {
    if let Some(name) = given {
        return if valid_name(name) {
            Ok(name.to_string())
        } else {
            Err(Error::BadName {
                name: clean_line(name).into_owned(),
            })
        };
    }
    match listed {
        Some(name) => Ok(name.to_string()),
        None => default_name_from(user).ok_or(Error::NoName),
    }
}

fn user_name() -> Option<String> {
    std::env::var(if cfg!(windows) { "USERNAME" } else { "USER" }).ok()
}

/// Your key, as found in the agents (`ctx.key` narrows the search).
pub(crate) fn resolve_me(ctx: &mut Ctx, people: &[Person]) -> Result<Me, Error> {
    if ctx.unlock.machine() {
        return Err(Error::MachineKeyOnly);
    }
    let key = ctx.key;
    let found = ctx.unlock.me(people, key, &mut *ctx.prompt)?;
    found.ok_or_else(|| ctx.unlock.no_key())
}

/// What a person's key line says: their name, SSH key, age key, salt, and the
/// proof that the SSH key vouches for the age key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhoAmI {
    pub name: String,
    /// `ssh-ed25519 AAAA…`
    pub ssh: String,
    /// `age1…`
    pub age: String,
    /// The salt of the person's entry.
    pub salt: Salt,
    /// One line of base64 (see [`crate::key::sign_proof`]).
    pub proof: String,
}

impl fmt::Display for WhoAmI {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {} {}",
            self.name, self.ssh, self.age, self.salt, self.proof
        )
    }
}

/// Reads what `klavo whoami` prints: the name, `ssh-ed25519`, the key, the
/// age key, the salt and the proof, separated by white space.
pub fn parse_whoami(line: &str) -> Result<WhoAmI, Error> {
    let bad = |reason: &str| Error::BadWhoami {
        reason: reason.into(),
    };
    let parts: Vec<&str> = line.split_whitespace().collect();
    let [name, algorithm, key, age, salt, proof] = parts.as_slice() else {
        return Err(bad(
            "it should have six parts: name, ssh-ed25519, key, age key, salt, proof",
        ));
    };
    if *algorithm != "ssh-ed25519" {
        return Err(bad("the second part should be ssh-ed25519"));
    }
    if !valid_name(name) {
        return Err(Error::BadName {
            name: clean_line(name).into_owned(),
        });
    }
    let ssh = format!("{algorithm} {key}");
    check_ssh(name, &ssh)?;
    check_age(name, age)?;
    let Some(salt) = Salt::parse(salt) else {
        return Err(bad(
            "the fifth part should be a salt (22 characters of base64url)",
        ));
    };
    if !verify_proof(&ssh, age, proof) {
        return Err(bad(
            "its proof isn't the SSH key's signature of the age key, so the line was changed or cut short",
        ));
    }
    Ok(WhoAmI {
        name: (*name).into(),
        ssh,
        age: (*age).into(),
        salt,
        proof: (*proof).into(),
    })
}

/// The salt for your entry: the listed one when it is yours, proven and
/// the key is not new, otherwise a fresh one.
pub(crate) fn chosen_salt(listed: Option<&Person>, ssh: &str, new_key: bool) -> Salt {
    listed
        .filter(|p| p.ssh == ssh && p.proven() && !new_key)
        .and_then(|p| p.salt.clone())
        .unwrap_or_else(Salt::generate)
}

/// Who you are: your listed name (or one made from your user name), keys
/// and proof. Two approvals.
pub fn whoami(ctx: &mut Ctx, name: Option<&str>) -> Result<WhoAmI, Error> {
    let people = optional_people(ctx)?;
    let me = resolve_me(ctx, &people)?;
    let derived = ctx.unlock.derive(&me, &people, false)?;
    let (ssh, age) = (derived.ssh.clone(), derived.recipient.clone());
    let name = pick_name(name, me.name.as_deref(), user_name().as_deref())?;
    let listed = people.iter().find(|p| p.name == name);
    let salt = chosen_salt(listed, &ssh, false);
    let proof = ctx.unlock.proof(&me, &age)?;
    Ok(WhoAmI {
        name,
        ssh,
        age,
        salt,
        proof,
    })
}

/// The people in `.sops.yaml`, or none if there is no file or no section.
fn optional_people(ctx: &Ctx) -> Result<Vec<Person>, Error> {
    Ok(ctx
        .ws
        .load()?
        .and_then(|s| s.klavo().map(|k| k.people.clone()))
        .unwrap_or_default())
}

/// Puts `name` in each of `groups`.
pub(super) fn grant_all(klavo: &mut Klavo, name: &str, groups: &[String]) -> Result<(), Error> {
    for g in groups {
        klavo.grant(name, g)?;
    }
    Ok(())
}

fn in_groups(groups: &[String]) -> String {
    if groups.is_empty() {
        String::new()
    } else {
        format!(" in {}", groups.join(", "))
    }
}

/// Sets Klavo up in this repository, with you as its first person. Three
/// approvals: two to derive your age key, one to sign your entry.
pub fn init(ctx: &mut Ctx, name: Option<&str>, no_commit: bool) -> Result<Changed, Error> {
    let existing = ctx.ws.load()?;
    if existing.as_ref().is_some_and(|s| s.klavo().is_some()) {
        return Err(Error::AlreadyInitialized);
    }
    let mut paths = vec![SOPS_YAML.to_string()];
    let readme = existing.is_none() && ctx.ws.read(README_PATH)?.is_none();
    if readme {
        paths.push(README_PATH.to_string());
    }
    ensure_clean(ctx, &paths, no_commit)?;

    let me = resolve_me(ctx, &[])?;
    let derived = ctx.unlock.derive(&me, &[], true)?;
    let (ssh, age) = (derived.ssh.clone(), derived.recipient.clone());
    let name = pick_name(name, None, user_name().as_deref())?;
    let proof = ctx.unlock.proof(&me, &age)?;

    let mut klavo = Klavo::new();
    klavo.add_person(Person {
        name: name.clone(),
        ssh,
        age,
        salt: Some(Salt::generate()),
        proof: Some(proof),
    })?;
    let mut files = Vec::new();
    let summary = match &existing {
        None => {
            klavo.add_group(Group {
                name: "default".into(),
                paths: vec!["secrets/**".into()],
                members: vec![name.clone()],
            })?;
            files.push((SOPS_YAML.to_string(), SopsYaml::new_file(&klavo)?));
            if readme {
                files.push((README_PATH.to_string(), README.to_string()));
            }
            format!("set up Klavo with {name} in the group default")
        }
        Some(sops) => {
            files.push((SOPS_YAML.to_string(), sops.with_klavo(&klavo)?));
            format!("adopted the existing .sops.yaml, with {name} as its first person")
        }
    };
    let meta = ChangeMeta {
        action: "init".into(),
        name: String::new(),
        message: "Set up Klavo".into(),
        no_commit,
    };
    write_and_publish(ctx, meta, files, summary)
}

/// Adds you (or updates your keys, or signs your entry again) and puts you
/// in `groups`. Three approvals: two to derive your age key, one to sign
/// your entry.
pub fn onboard(
    ctx: &mut Ctx,
    groups: &[String],
    name: Option<&str>,
    no_commit: bool,
) -> Result<Changed, Error> {
    let people = current_klavo(ctx)?.people;
    ensure_clean(ctx, &[SOPS_YAML.to_string()], no_commit)?;
    let me = resolve_me(ctx, &people)?;
    // Not checked against your listed keys: onboarding is how a wrong
    // listing is put right.
    let derived = ctx.unlock.derive(&me, &[], true)?;
    let (ssh, age) = (derived.ssh.clone(), derived.recipient.clone());
    let name = pick_name(name, me.name.as_deref(), user_name().as_deref())?;
    let proof = ctx.unlock.proof(&me, &age)?;
    let meta = ChangeMeta {
        action: "onboard".into(),
        name: name.clone(),
        message: format!("Onboard {name}"),
        no_commit,
    };
    change_config(ctx, meta, |klavo| {
        let listed = klavo.people.iter().find(|p| p.name == name).cloned();
        let salt = chosen_salt(listed.as_ref(), &ssh, false);
        let what = match listed {
            Some(p) if p.ssh == ssh && p.age == age && p.proven() => {
                if groups.is_empty() {
                    return Err(Error::NothingToDo {
                        what: format!(
                            "{name} is already listed with these keys: add `-g <group>` to join a group, or run `klavo status`"
                        ),
                    });
                }
                format!("{name} was already listed")
            }
            // Same keys, but no valid proof: the entry is signed again.
            Some(p) if p.ssh == ssh && p.age == age => {
                klavo.set_person_keys(
                    &name,
                    ssh.clone(),
                    age.clone(),
                    salt.clone(),
                    Some(proof.clone()),
                )?;
                format!("signed {name}'s entry again")
            }
            Some(_) => {
                klavo.set_person_keys(
                    &name,
                    ssh.clone(),
                    age.clone(),
                    salt.clone(),
                    Some(proof.clone()),
                )?;
                format!("replaced {name}'s keys")
            }
            None => {
                klavo.add_person(Person {
                    name: name.clone(),
                    ssh: ssh.clone(),
                    age: age.clone(),
                    salt: Some(salt.clone()),
                    proof: Some(proof.clone()),
                })?;
                format!("added {name}")
            }
        };
        grant_all(klavo, &name, groups)?;
        Ok(format!("{what}{}", in_groups(groups)))
    })
}

/// Adds the person a `klavo whoami` line describes. No approval.
pub fn add(
    ctx: &mut Ctx,
    line: &str,
    groups: &[String],
    no_commit: bool,
) -> Result<Changed, Error> {
    let who = parse_whoami(line)?;
    let meta = ChangeMeta {
        action: "add".into(),
        name: who.name.clone(),
        message: format!("Add {}", who.name),
        no_commit,
    };
    change_config(ctx, meta, |klavo| {
        klavo.add_person(Person {
            name: who.name.clone(),
            ssh: who.ssh.clone(),
            age: who.age.clone(),
            salt: Some(who.salt.clone()),
            proof: Some(who.proof.clone()),
        })?;
        grant_all(klavo, &who.name, groups)?;
        Ok(format!("added {}{}", who.name, in_groups(groups)))
    })
}

/// The keys of one agent, and who `.sops.yaml` says each belongs to.
#[derive(Debug)]
pub struct AgentKeys {
    pub kind: AgentKind,
    pub location: String,
    pub keys: Vec<(FoundKey, Option<String>)>,
}

#[derive(Debug)]
pub struct KeyList {
    pub agents: Vec<AgentKeys>,
    pub unreachable: Vec<Unreachable>,
}

/// Every key in every agent. No approval; works without `.sops.yaml`.
pub fn key_list(ctx: &mut Ctx) -> Result<KeyList, Error> {
    let people = optional_people(ctx)?;
    let found = ctx.unlock.keys()?;
    let agents = ctx
        .unlock
        .agents()
        .iter()
        .enumerate()
        .map(|(i, agent)| AgentKeys {
            kind: agent.kind(),
            location: agent.location().to_string(),
            keys: found
                .iter()
                .filter(|f| f.agent == i)
                .map(|f| {
                    let line = f.key.public_line();
                    let owner = people
                        .iter()
                        .find(|p| p.ssh == line)
                        .map(|p| p.name.clone());
                    (f.clone(), owner)
                })
                .collect(),
        })
        .collect();
    Ok(KeyList {
        agents,
        unreachable: ctx.unlock.unreachable().to_vec(),
    })
}

/// Signs twice and checks that the agent gives the same answer. Two approvals.
pub fn key_check(ctx: &mut Ctx) -> Result<(), Error> {
    let people = optional_people(ctx)?;
    let me = resolve_me(ctx, &people)?;
    ctx.unlock.derive(&me, &people, true)?;
    Ok(())
}

/// Your age public key, checked against `.sops.yaml` if you're listed. One
/// approval.
pub fn key_show(ctx: &mut Ctx) -> Result<String, Error> {
    let people = optional_people(ctx)?;
    let me = resolve_me(ctx, &people)?;
    Ok(ctx.unlock.derive(&me, &people, false)?.recipient.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_name_follows_the_rules() {
        let name = |u: &str| default_name_from(Some(u));
        assert_eq!(name("Carol"), Some("carol".into()));
        assert_eq!(name("carol.van Dijk"), Some("carol-van-dijk".into()));
        assert_eq!(name("a_b-c9"), Some("a_b-c9".into()));
        assert_eq!(name("1carol"), None);
        assert_eq!(name(""), None);
        assert_eq!(name("true"), None);
        assert_eq!(name(&"x".repeat(33)), None);
        assert_eq!(default_name_from(None), None);
    }

    #[test]
    fn pick_name_order_and_failure() {
        assert_eq!(
            pick_name(Some("ben"), Some("ana"), Some("jo")).unwrap(),
            "ben"
        );
        assert_eq!(pick_name(None, Some("ana"), Some("jo")).unwrap(), "ana");
        assert_eq!(pick_name(None, None, Some("Jo")).unwrap(), "jo");
        assert!(matches!(
            pick_name(None, None, Some("1")),
            Err(Error::NoName)
        ));
        assert!(matches!(pick_name(None, None, None), Err(Error::NoName)));
        assert!(matches!(
            pick_name(Some("Ben"), None, Some("jo")),
            Err(Error::BadName { .. })
        ));
    }
}
