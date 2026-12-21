//! Membership, groups and machines.

use std::fmt;

use age::secrecy::ExposeSecret;
use zeroize::Zeroizing;

use super::Ctx;
use super::config_change::{
    ChangeMeta, Changed, change_config, change_config_rules, current_klavo,
};
use super::join::{grant_all, resolve_me};
use crate::Error;
use crate::config::{Group, GroupRules, Klavo, Machine, SopsYaml};
use crate::files::{self, FileState, SecretFile};
use crate::git::Published;
use crate::sops::format::Rules;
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
    let refuse = |file, why| Error::NonAgeInGroup {
        group: group.to_string(),
        file,
        why,
    };
    check_foreign_in(ws, klavo, |f| f.group.as_deref() == Some(group), refuse)
}

/// [`check_foreign`] for the files `mine` picks, refused with `refuse`
/// (the file, and why).
fn check_foreign_in(
    ws: &Workspace,
    klavo: &Klavo,
    mine: impl Fn(&SecretFile) -> bool,
    refuse: impl Fn(String, &'static str) -> Error,
) -> Result<(), Error> {
    for f in scan_with(ws, klavo)? {
        if !mine(&f) {
            continue;
        }
        if let FileState::NonAge { unchecked_syntax } = f.state {
            return Err(refuse(
                clean_line(&f.path).into_owned(),
                crate::files::non_age_reason(unchecked_syntax),
            ));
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
            .filter(|f| {
                f.group.as_ref().is_some_and(|g| groups.contains(g))
                    || f.owner.as_deref() == Some(name)
            })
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

/// Creates a group. Without `members` it holds you. With `kubernetes`, its
/// rules encrypt only `data` and `stringData`.
pub fn group_add(
    ctx: &mut Ctx,
    name: &str,
    globs: &[String],
    members: &[String],
    kubernetes: bool,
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
    change_config_rules(ctx, m, |klavo, rules| {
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
        let only = if kubernetes {
            rules.push(GroupRules {
                group: name.into(),
                selectors: Rules::kubernetes(),
            });
            format!(", encrypting only {K8S_FIELDS}")
        } else {
            String::new()
        };
        Ok(format!(
            "added the group {name} with {}{only}",
            members.join(", ")
        ))
    })
}

/// How the Kubernetes rules are named in summaries.
const K8S_FIELDS: &str = "`data` and `stringData`";

fn needs_member() -> Error {
    Error::NeedsFlag {
        flag: "--member".into(),
    }
}

/// Replaces a group's path patterns, unless `globs` is empty, and with
/// `kubernetes`, makes its rules encrypt only `data` and `stringData`
/// (`true`) or every value again (`false`).
pub fn group_edit(
    ctx: &mut Ctx,
    name: &str,
    globs: &[String],
    kubernetes: Option<bool>,
    no_commit: bool,
) -> Result<Changed, Error> {
    let ws = ctx.ws;
    let current = ws.load()?.ok_or(Error::NoSopsYaml)?;
    let is_kubernetes = current.group_rules(name).is_some_and(Rules::is_kubernetes);
    let m = meta(
        "group-edit",
        name.into(),
        if globs.is_empty() {
            format!("Change the encryption rules of {name}")
        } else {
            format!("Change the paths of {name}")
        },
        no_commit,
    );
    change_config_rules(ctx, m, |klavo, rules| {
        // Unknown names get the model's suggestion.
        if !klavo.groups.iter().any(|g| g.name == name) {
            klavo.set_group_paths(name, Vec::new())?;
        }
        let mut parts = Vec::new();
        if !globs.is_empty() {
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
            parts.push(format!("{name} now covers {}", globs.join(", ")));
        }
        match kubernetes {
            Some(true) if is_kubernetes => {
                return Err(Error::AlreadyKubernetes { group: name.into() });
            }
            Some(false) if !is_kubernetes => {
                return Err(Error::NotKubernetes { group: name.into() });
            }
            Some(on) => {
                rules.push(GroupRules {
                    group: name.into(),
                    selectors: if on {
                        Rules::kubernetes()
                    } else {
                        Rules::default()
                    },
                });
                let what = if on {
                    format!("only {K8S_FIELDS}")
                } else {
                    "every value".to_string()
                };
                let text = if parts.is_empty() {
                    format!("{name} now encrypts {what}")
                } else {
                    format!("encrypts {what}")
                };
                parts.push(format!(
                    "{text}; run `klavo sync` to re-encrypt its files that way"
                ));
            }
            None => {}
        }
        Ok(parts.join(" and "))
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

/// Sets where personal files go (`patterns`), or turns personal folders off
/// (`None`), which is refused while they hold files.
pub fn personal(
    ctx: &mut Ctx,
    patterns: Option<&[String]>,
    no_commit: bool,
) -> Result<Changed, Error> {
    let ws = ctx.ws;
    let m = meta(
        "personal",
        if patterns.is_some() { "folders" } else { "off" }.into(),
        match patterns {
            Some(_) => "Set where personal files go".into(),
            None => "Turn personal folders off".into(),
        },
        no_commit,
    );
    change_config(ctx, m, |klavo| match patterns {
        Some(patterns) => {
            klavo.set_personal(patterns.to_vec())?;
            check_foreign_in(
                ws,
                klavo,
                |f| f.owner.is_some(),
                |file, why| Error::NonAgePersonal { file, why },
            )?;
            Ok(format!(
                "personal files now go in {}: each person and machine reads only their own",
                patterns.join(", ")
            ))
        }
        None => {
            let files: Vec<String> = scan_with(ws, klavo)?
                .into_iter()
                .filter(|f| f.owner.is_some())
                .map(|f| clean_line(&f.path).into_owned())
                .collect();
            if !files.is_empty() {
                return Err(Error::PersonalHasFiles { files });
            }
            klavo.set_personal(Vec::new())?;
            Ok("turned personal folders off".into())
        }
    })
}
