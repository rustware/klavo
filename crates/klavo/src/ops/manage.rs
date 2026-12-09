//! Membership, groups and machines.

use std::fmt;
use std::path::Path;

use age::secrecy::ExposeSecret;
use klavo_sops::{Format, SopsFile};
use zeroize::Zeroizing;

use super::Ctx;
use super::config_change::{ChangeMeta, Changed, change_config, current_klavo};
use super::join::resolve_me;
use crate::Error;
use crate::config::{Group, Klavo, Machine};
use crate::term::clean;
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
}

impl fmt::Debug for MachineAdded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MachineAdded")
            .field("changed", &self.changed)
            .field("generated", &self.generated.as_ref().map(|_| "<secret>"))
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

/// The files (sops formats only) that belong to `group` in `klavo`.
fn files_of(ws: &Workspace, klavo: &Klavo, group: &str) -> Result<Vec<String>, Error> {
    Ok(ws
        .files()?
        .into_iter()
        .filter(|f| Format::from_path(Path::new(f)).is_some())
        .filter(|f| klavo.group_for(f).is_some_and(|g| g.name == group))
        .collect())
}

/// Refuses a group that would take over a file encrypted for non-age keys.
fn check_non_age(ws: &Workspace, klavo: &Klavo, group: &str) -> Result<(), Error> {
    for file in files_of(ws, klavo, group)? {
        let Some(format) = Format::from_path(Path::new(&file)) else {
            continue;
        };
        let text = match ws.read(&file) {
            Ok(Some(text)) => text,
            Ok(None) => continue,
            Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::InvalidData => {
                continue;
            }
            Err(e) => return Err(e),
        };
        if SopsFile::parse(format, &text).is_ok_and(|f| !f.metadata.age_only()) {
            return Err(Error::NonAgeInGroup {
                group: group.into(),
                file: clean(&file).into_owned(),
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
                .map(|f| clean(&f).into_owned());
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
        let groups = klavo.remove_member(name)?;
        // Group membership is untouched by the removal, so the paths still tell
        // which files each of their groups holds.
        for g in &groups {
            could_read.extend(files_of(ws, klavo, g)?);
        }
        could_read.sort();
        could_read.dedup();
        could_read = could_read.iter().map(|f| clean(f).into_owned()).collect();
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

/// Puts a person or machine in a group.
pub fn grant(ctx: &mut Ctx, name: &str, group: &str, no_commit: bool) -> Result<Changed, Error> {
    let m = meta(
        "grant",
        format!("{name}-{group}"),
        format!("Grant {name} access to {group}"),
        no_commit,
    );
    change_config(ctx, m, |klavo| {
        klavo.grant(name, group)?;
        Ok(format!("added {name} to {group}"))
    })
}

/// Takes a person or machine out of a group.
pub fn revoke(ctx: &mut Ctx, name: &str, group: &str, no_commit: bool) -> Result<Changed, Error> {
    let m = meta(
        "revoke",
        format!("{name}-{group}"),
        format!("Revoke {name}'s access to {group}"),
        no_commit,
    );
    change_config(ctx, m, |klavo| {
        klavo.revoke(name, group)?;
        Ok(format!("removed {name} from {group}"))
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
            Err(Error::NoKey { .. }) => return Err(needs_member()),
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
        check_non_age(ws, klavo, name)?;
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
        check_non_age(ws, klavo, name)?;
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
        let files = files_of(ws, klavo, name)?;
        if !files.is_empty() {
            return Err(Error::GroupHasFiles {
                group: name.into(),
                files: files.iter().map(|f| clean(f).into_owned()).collect(),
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
    let changed = change_config(ctx, m, |klavo| {
        klavo.add_machine(Machine {
            name: name.into(),
            age: public.clone(),
        })?;
        for g in groups {
            klavo.grant(name, g)?;
        }
        Ok(if groups.is_empty() {
            format!("added the machine {name}")
        } else {
            format!("added the machine {name} to {}", groups.join(", "))
        })
    })?;
    Ok(MachineAdded { changed, generated })
}
