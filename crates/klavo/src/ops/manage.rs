//! Membership, groups and machines.

use std::fmt;

use age::secrecy::ExposeSecret;
use zeroize::Zeroizing;

use super::Ctx;
use super::config_change::{ChangeMeta, Changed, change_config, current_klavo};
use super::join::{grant_all, resolve_me};
use crate::Error;
use crate::config::{Group, Klavo, Machine, SopsYaml};
use crate::files::{self, FileState, SecretFile};
use crate::git::Published;
use crate::term::clean_line;
use crate::workspace::Workspace;

/// What `remove` did.
#[derive(Debug)]
pub struct Removed {
    pub changed: Changed,
    /// Files of the groups the person was in, sorted: they could read
    /// these, and keep what they've already seen.
    pub could_read: Vec<String>,
}

/// What `machine add` did.
pub struct MachineAdded {
    pub changed: Changed,
    /// The `AGE-SECRET-KEY-1…` line, only when Klavo generated the key.
    pub generated: Option<Zeroizing<String>>,
    /// Set when `.sops.yaml` lists the generated key but committing it
    /// failed ([`Error::NotCommitted`]): the key must still be shown, once,
    /// before this. `changed.published` then says nothing was committed.
    pub publish_error: Option<Error>,
}

impl fmt::Debug for MachineAdded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MachineAdded")
            .field("changed", &self.changed)
            .field("generated", &self.generated.as_ref().map(|_| "<secret>"))
            .field("publish_error", &self.publish_error)
            .finish()
    }
}

fn meta(action: &str, name: String, message: String, no_commit: bool) -> ChangeMeta {
    ChangeMeta {
        action: action.into(),
        name,
        message,
        no_commit,
    }
}

/// Every file Klavo tracks, classified against `klavo` as it would be
/// written to `.sops.yaml`.
fn scan_with(ws: &Workspace, klavo: &Klavo) -> Result<Vec<SecretFile>, Error> {
    let sops = ws.load()?.ok_or(Error::NoSopsYaml)?;
    let cfg = SopsYaml::parse(&sops.with_klavo(klavo)?)?;
    files::scan(ws, &cfg)
}

/// Refuses a group that would take over a file Klavo can't keep in line
/// with it: one encrypted for non-age keys. Sops files in any format,
/// INI and binary included, are re-keyed by `sync`.
fn check_foreign(ws: &Workspace, klavo: &Klavo, group: &str) -> Result<(), Error> {
    for f in scan_with(ws, klavo)? {
        if f.group.as_deref() != Some(group) {
            continue;
        }
        if let FileState::NonAge { unchecked_syntax } = f.state {
            return Err(Error::NonAgeInGroup {
                group: group.to_string(),
                file: clean_line(&f.path).into_owned(),
                why: crate::files::non_age_reason(unchecked_syntax),
            });
        }
    }
    Ok(())
}

/// Applies `change` to `klavo`. If the model refuses because two groups'
/// patterns overlap, looks for a real file both claim, to name it.
fn apply_checked(
    ws: &Workspace,
    klavo: &mut Klavo,
    change: impl Fn(&mut Klavo) -> Result<(), Error>,
    unchecked: impl FnOnce(&mut Klavo),
) -> Result<(), Error> {
    match change(klavo) {
        Err(Error::GroupsOverlap { a, b, file: None }) => {
            let mut raw = klavo.clone();
            unchecked(&mut raw);
            let files = ws.files()?;
            let file = raw
                .overlaps(&files)
                .into_iter()
                .find_map(|o| o.file)
                .map(|f| clean_line(&f).into_owned());
            Err(Error::GroupsOverlap { a, b, file })
        }
        other => other,
    }
}

/// Takes a person or machine out of every group and the list.
pub fn remove(ctx: &mut Ctx, name: &str, no_commit: bool) -> Result<Removed, Error> {
    let ws = ctx.ws;
    let m = meta("remove", name.into(), format!("Remove {name}"), no_commit);
    let mut could_read = Vec::new();
    let changed = change_config(ctx, m, |klavo| {
        let age = klavo
            .people
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.age.clone())
            .or_else(|| {
                klavo
                    .machines
                    .iter()
                    .find(|m| m.name == name)
                    .map(|m| m.age.clone())
            });
        let files = scan_with(ws, klavo)?;
        let groups = klavo.remove_member(name)?;
        could_read = files
            .into_iter()
            .filter(|f| f.group.as_ref().is_some_and(|g| groups.contains(g)))
            .filter(|f| age.as_ref().is_some_and(|a| f.recipients.contains(a)))
            .map(|f| clean_line(&f.path).into_owned())
            .collect();
        could_read.sort();
        Ok(if groups.is_empty() {
            format!("removed {name}")
        } else {
            format!("removed {name} from {}", groups.join(", "))
        })
    })?;
    Ok(Removed {
        changed,
        could_read,
    })
}

/// Each group once, in the order given.
fn distinct(groups: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for g in groups {
        if !out.contains(g) {
            out.push(g.clone());
        }
    }
    out
}

/// Puts a person or machine in one or more groups, as one change. Nothing
/// changes unless every group can take them.
pub fn grant(
    ctx: &mut Ctx,
    name: &str,
    groups: &[String],
    no_commit: bool,
) -> Result<Changed, Error> {
    let groups = distinct(groups);
    let list = groups.join(", ");
    let m = meta(
        "grant",
        format!("{name}-{}", groups.join("-")),
        format!("Grant {name} access to {list}"),
        no_commit,
    );
    change_config(ctx, m, |klavo| {
        grant_all(klavo, name, &groups)?;
        Ok(format!("added {name} to {list}"))
    })
}

/// Takes a person or machine out of one or more groups, as one change.
/// Nothing changes unless they can leave every group.
pub fn revoke(
    ctx: &mut Ctx,
    name: &str,
    groups: &[String],
    no_commit: bool,
) -> Result<Changed, Error> {
    let groups = distinct(groups);
    let list = groups.join(", ");
    let m = meta(
        "revoke",
        format!("{name}-{}", groups.join("-")),
        format!("Revoke {name}'s access to {list}"),
        no_commit,
    );
    change_config(ctx, m, |klavo| {
        for g in &groups {
            klavo.revoke(name, g)?;
        }
        Ok(format!("removed {name} from {list}"))
    })
}

/// Creates a group. Without `members` it holds you.
pub fn group_add(
    ctx: &mut Ctx,
    name: &str,
    globs: &[String],
    members: &[String],
    no_commit: bool,
) -> Result<Changed, Error> {
    let members = if members.is_empty() {
        let people = current_klavo(ctx)?.people;
        match resolve_me(ctx, &people) {
            Ok(me) => vec![me.name.ok_or_else(needs_member)?],
            Err(Error::NoKey { .. } | Error::MachineKeyOnly) => return Err(needs_member()),
            Err(e) => return Err(e),
        }
    } else {
        members.to_vec()
    };
    let ws = ctx.ws;
    let m = meta(
        "group-add",
        name.into(),
        format!("Add the group {name}"),
        no_commit,
    );
    change_config(ctx, m, |klavo| {
        let group = Group {
            name: name.into(),
            paths: globs.to_vec(),
            members: members.clone(),
        };
        apply_checked(
            ws,
            klavo,
            |k| k.add_group(group.clone()),
            |k| k.groups.push(group.clone()),
        )?;
        check_foreign(ws, klavo, name)?;
        Ok(format!(
            "added the group {name} with {}",
            members.join(", ")
        ))
    })
}

fn needs_member() -> Error {
    Error::NeedsFlag {
        flag: "--member".into(),
    }
}

/// Replaces a group's path patterns.
pub fn group_edit(
    ctx: &mut Ctx,
    name: &str,
    globs: &[String],
    no_commit: bool,
) -> Result<Changed, Error> {
    let ws = ctx.ws;
    let m = meta(
        "group-edit",
        name.into(),
        format!("Change the paths of {name}"),
        no_commit,
    );
    change_config(ctx, m, |klavo| {
        apply_checked(
            ws,
            klavo,
            |k| k.set_group_paths(name, globs.to_vec()),
            |k| {
                if let Some(g) = k.groups.iter_mut().find(|g| g.name == name) {
                    g.paths = globs.to_vec();
                }
            },
        )?;
        check_foreign(ws, klavo, name)?;
        Ok(format!("{name} now covers {}", globs.join(", ")))
    })
}

/// Deletes a group with no files.
pub fn group_remove(ctx: &mut Ctx, name: &str, no_commit: bool) -> Result<Changed, Error> {
    let ws = ctx.ws;
    let m = meta(
        "group-remove",
        name.into(),
        format!("Remove the group {name}"),
        no_commit,
    );
    change_config(ctx, m, |klavo| {
        // Unknown names get the model's suggestion.
        if !klavo.groups.iter().any(|g| g.name == name) {
            klavo.remove_group(name)?;
        }
        let files: Vec<String> = scan_with(ws, klavo)?
            .into_iter()
            .filter(|f| f.group.as_deref() == Some(name))
            .map(|f| clean_line(&f.path).into_owned())
            .collect();
        if !files.is_empty() {
            return Err(Error::GroupHasFiles {
                group: name.into(),
                files,
            });
        }
        klavo.remove_group(name)?;
        Ok(format!("removed the group {name}"))
    })
}

/// Adds a machine, with a key Klavo generates or the public `age` key given,
/// and puts it in `groups`.
pub fn machine_add(
    ctx: &mut Ctx,
    name: &str,
    groups: &[String],
    age: Option<&str>,
    no_commit: bool,
) -> Result<MachineAdded, Error> {
    let (public, generated) = match age {
        Some(key) => (key.to_string(), None),
        None => {
            let id = age::x25519::Identity::generate();
            (
                id.to_public().to_string(),
                Some(Zeroizing::new(id.to_string().expose_secret().to_string())),
            )
        }
    };
    let m = meta(
        "machine-add",
        name.into(),
        format!("Add the machine {name}"),
        no_commit,
    );
    let summary = if groups.is_empty() {
        format!("added the machine {name}")
    } else {
        format!("added the machine {name} to {}", groups.join(", "))
    };
    let changed = change_config(ctx, m, |klavo| {
        klavo.add_machine(Machine {
            name: name.into(),
            age: public.clone(),
        })?;
        for g in groups {
            klavo.grant(name, g)?;
        }
        Ok(summary.clone())
    });
    match changed {
        Ok(changed) => Ok(MachineAdded {
            changed,
            generated,
            publish_error: None,
        }),
        // `.sops.yaml` lists the key now: losing it would leave a machine
        // nobody can be.
        Err(e @ Error::NotCommitted { .. }) if generated.is_some() => Ok(MachineAdded {
            changed: Changed {
                summary,
                published: Published {
                    branch: None,
                    no_repo: false,
                    pushed: false,
                    link: None,
                    push_error: None,
                },
            },
            generated,
            publish_error: Some(e),
        }),
        Err(e) => Err(e),
    }
}
