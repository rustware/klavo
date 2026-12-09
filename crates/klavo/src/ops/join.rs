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
use crate::key::FoundKey;
use crate::term::clean;
use crate::unlock::Me;

const README_PATH: &str = "secrets/README.md";
const README: &str = "# Secrets

The files in this directory are encrypted with [SOPS](https://github.com/getsops/sops). Who can read them is set in `.sops.yaml` and managed with [Klavo](https://klavo.dev).

- Install Klavo: `npm i -g klavo` or `cargo install klavo`.
- Get access: run `klavo onboard` and open the pull request it links to. Someone who already has access finishes it with `klavo sync`.
- Run your app with these secrets: `klavo run -- <command>`.
";

/// A name made from the user name: lowercase, anything else becomes `-`.
fn name_from_user(user: &str) -> Option<String> {
    let name: String = user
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

fn default_name() -> Result<String, Error> {
    let var = if cfg!(windows) { "USERNAME" } else { "USER" };
    std::env::var(var)
        .ok()
        .and_then(|u| name_from_user(&u))
        .ok_or(Error::NoName)
}

/// Your key, as found in the agents. `preferred` is a fingerprint.
fn resolve_me(ctx: &mut Ctx, people: &[Person], preferred: Option<&str>) -> Result<Me, Error> {
    let found = ctx.unlock.me(people, preferred, &mut *ctx.prompt)?;
    found.ok_or_else(|| Error::NoKey {
        unreachable: ctx
            .unlock
            .unreachable()
            .iter()
            .map(|u| format!("{}: {}", clean(&u.location), clean(&u.reason)))
            .collect(),
    })
}

/// What a person's key line says: their name, SSH key and age key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhoAmI {
    pub name: String,
    /// `ssh-ed25519 AAAA…`
    pub ssh: String,
    /// `age1…`
    pub age: String,
}

impl fmt::Display for WhoAmI {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.name, self.ssh, self.age)
    }
}

/// Reads what `klavo whoami` prints: the name, `ssh-ed25519`, the key, and
/// the age key, separated by white space.
pub fn parse_whoami(line: &str) -> Result<WhoAmI, Error> {
    let bad = |reason: &str| Error::BadWhoami {
        reason: reason.into(),
    };
    let parts: Vec<&str> = line.split_whitespace().collect();
    let [name, algorithm, key, age] = parts.as_slice() else {
        return Err(bad(
            "it should have four parts: name, ssh-ed25519, key, age key",
        ));
    };
    if *algorithm != "ssh-ed25519" {
        return Err(bad("the second part should be ssh-ed25519"));
    }
    if !valid_name(name) {
        return Err(Error::BadName {
            name: clean(name).into_owned(),
        });
    }
    let ssh = format!("{algorithm} {key}");
    check_ssh(name, &ssh)?;
    check_age(name, age)?;
    Ok(WhoAmI {
        name: (*name).into(),
        ssh,
        age: (*age).into(),
    })
}

/// Who you are: your listed name (or one made from your user name) and
/// keys. One approval.
pub fn whoami(ctx: &mut Ctx) -> Result<WhoAmI, Error> {
    let people = optional_people(ctx)?;
    let me = resolve_me(ctx, &people, None)?;
    let derived = ctx.unlock.derive(&me, &people, false)?;
    let (ssh, age) = (derived.ssh.clone(), derived.recipient.clone());
    let name = match me.name {
        Some(name) => name,
        None => default_name()?,
    };
    Ok(WhoAmI { name, ssh, age })
}

/// The people in `.sops.yaml`, or none if there is no file or no section.
fn optional_people(ctx: &Ctx) -> Result<Vec<Person>, Error> {
    Ok(ctx
        .ws
        .load()?
        .and_then(|s| s.klavo().map(|k| k.people.clone()))
        .unwrap_or_default())
}

fn grant_all(klavo: &mut Klavo, name: &str, groups: &[String]) -> Result<(), Error> {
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

/// Sets Klavo up in this repository, with you as its first person. Two
/// approvals.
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

    let me = resolve_me(ctx, &[], None)?;
    let derived = ctx.unlock.derive(&me, &[], true)?;
    let (ssh, age) = (derived.ssh.clone(), derived.recipient.clone());
    let name = match name {
        Some(n) => n.to_string(),
        None => default_name()?,
    };

    let mut klavo = Klavo::new();
    klavo.add_person(Person {
        name: name.clone(),
        ssh,
        age,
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

/// Adds you (or updates your keys) and puts you in `groups`. Two approvals.
pub fn onboard(
    ctx: &mut Ctx,
    groups: &[String],
    name: Option<&str>,
    key: Option<&str>,
    no_commit: bool,
) -> Result<Changed, Error> {
    let people = current_klavo(ctx)?.people;
    ensure_clean(ctx, &[SOPS_YAML.to_string()], no_commit)?;
    let me = resolve_me(ctx, &people, key)?;
    let derived = ctx.unlock.derive(&me, &people, true)?;
    let (ssh, age) = (derived.ssh.clone(), derived.recipient.clone());
    let name = match (name, &me.name) {
        (Some(n), _) => n.to_string(),
        (None, Some(listed)) => listed.clone(),
        (None, None) => default_name()?,
    };
    let meta = ChangeMeta {
        action: "onboard".into(),
        name: name.clone(),
        message: format!("Onboard {name}"),
        no_commit,
    };
    change_config(ctx, meta, |klavo| {
        let listed = klavo.people.iter().find(|p| p.name == name).cloned();
        let what = match listed {
            Some(p) if p.ssh == ssh && p.age == age => {
                if groups.is_empty() {
                    return Err(Error::NothingToDo {
                        what: format!(
                            "{name} is already listed with these keys: add `-g <group>` to join a group, or run `klavo status`"
                        ),
                    });
                }
                format!("{name} was already listed")
            }
            Some(_) => {
                klavo.set_person_keys(&name, ssh.clone(), age.clone())?;
                format!("replaced {name}'s keys")
            }
            None => {
                klavo.add_person(Person {
                    name: name.clone(),
                    ssh: ssh.clone(),
                    age: age.clone(),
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
    let me = resolve_me(ctx, &people, None)?;
    ctx.unlock.derive(&me, &people, true)?;
    Ok(())
}

/// Your age public key, checked against `.sops.yaml` if you're listed. One
/// approval.
pub fn key_show(ctx: &mut Ctx) -> Result<String, Error> {
    let people = optional_people(ctx)?;
    let me = resolve_me(ctx, &people, None)?;
    Ok(ctx.unlock.derive(&me, &people, false)?.recipient.clone())
}
