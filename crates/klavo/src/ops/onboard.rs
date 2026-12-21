//! `onboard`: adds you, or lists a new salt and age key for you. When your
//! own age key changes and this run can derive the one your entry lists
//! now, the files that key reads are re-encrypted for the new one in the
//! same commit, as `sync` would. [`onboard_plan`] works out what would
//! happen and asks the agent for every signature; [`onboard_apply`] writes
//! and commits it.

use std::path::Path;

use age::x25519::Identity;

use super::Ctx;
use super::config_change::{
    ChangeMeta, Changed, SOPS_YAML, ensure_clean, publish, write_and_publish,
};
use super::join::{chosen_salt, grant_all, in_groups, keeps_listed_salt, pick_name, resolve_me};
use super::sync::{self, Basis, SyncPlan, require_proofs};
use crate::Error;
use crate::config::{Klavo, Person, SopsYaml};
use crate::files;
use crate::git::{Change, FormerMember, Git};
use crate::sops::format::{Format, Metadata};
use crate::term::clean_line;

/// What `onboard` does to your entry.
enum Entry {
    /// It is valid and gives the age key it lists: left as it is.
    Kept,
    /// It gets these keys, salt and proof (or is added with them).
    Write {
        ssh: String,
        age: String,
        salt: crate::key::Salt,
        proof: String,
    },
}

/// Whether your own age key changes, and what becomes of your files.
enum Own {
    /// It doesn't: you're added, kept, or another SSH key replaces an entry.
    No,
    /// It does, and `old` is the age key your entry lists now, derived with
    /// its salt: it decrypts the files in `plan` to re-encrypt them. Only
    /// in memory: never listed, proven or printed.
    Held {
        old: Identity,
        old_age: String,
        plan: SyncPlan,
        /// Files outside Klavo's groups that list `old_age`: left as they
        /// are.
        outside: Vec<String>,
    },
    /// It does, and this run can't derive the age key your entry lists.
    NotHeld {
        alone: Vec<String>,
        shared: Vec<String>,
    },
}

/// What [`onboard_plan`] worked out; nothing is written yet.
pub struct Onboarding {
    name: String,
    ssh: String,
    no_commit: bool,
    /// `.sops.yaml` as it was planned against.
    before: String,
    /// `.sops.yaml` with your entry changed.
    after: String,
    klavo: Klavo,
    summary: String,
    own: Own,
}

impl std::fmt::Debug for Onboarding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Onboarding")
            .field("name", &self.name)
            .field("summary", &self.summary)
            .field("reencrypts", &self.reencrypts())
            .field("alone", &self.alone())
            .field("shared", &self.shared())
            .finish_non_exhaustive()
    }
}

impl Onboarding {
    /// `.sops.yaml`'s `klavo:` section as it will be.
    pub fn klavo(&self) -> &Klavo {
        &self.klavo
    }

    /// When your age key changes and this run holds the one listed now:
    /// what re-encrypting your files for the new one does, as `sync`'s plan.
    pub fn reencrypts(&self) -> Option<&SyncPlan> {
        match &self.own {
            Own::Held { plan, .. } => Some(plan),
            _ => None,
        }
    }

    /// When your age key changes and this run can't derive the one listed
    /// now: the groups with files where you are the only person, whose
    /// files nobody can re-encrypt for your new key. Sorted.
    pub fn alone(&self) -> &[String] {
        match &self.own {
            Own::NotHeld { alone, .. } => alone,
            _ => &[],
        }
    }

    /// When your age key changes and this run holds the one listed now:
    /// the files outside Klavo's groups that list it. They aren't
    /// re-encrypted. Sorted.
    pub fn outside(&self) -> &[String] {
        match &self.own {
            Own::Held { outside, .. } => outside,
            _ => &[],
        }
    }

    /// Your name, as `.sops.yaml` lists you.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Like [`Onboarding::alone`], the groups with files where someone else
    /// is a person member and can re-encrypt them with `klavo sync`.
    pub fn shared(&self) -> &[String] {
        match &self.own {
            Own::NotHeld { shared, .. } => shared,
            _ => &[],
        }
    }
}

/// What [`onboard_apply`] did.
#[derive(Debug)]
pub struct Onboarded {
    pub changed: Changed,
    /// The files re-encrypted for your new age key in the same commit.
    pub reencrypted: Vec<String>,
    /// The groups whose files a teammate re-encrypts for your new age key
    /// with `klavo sync` on this branch.
    pub teammates: Vec<String>,
}

/// Works out what `onboard` does, before anything is written: adds you, or
/// lists a new salt and age key for you, and puts you in `groups`. An entry
/// that is valid and gives the age key it lists is kept, unless `new_key`
/// asks for a new salt.
///
/// When your own entry (your SSH key) gets a new age key, the age key it
/// lists now is derived with its salt first. If that gives the listed key,
/// the files it reads are surveyed as `sync` would, for the members of the
/// new `.sops.yaml`; if some of them couldn't be re-encrypted, or `sync`
/// would refuse (another person's entry isn't valid, other uncommitted
/// changes), nothing is changed. If it doesn't, the groups with files
/// you're in are sorted into those where you are the only person and the
/// others. Git's history is never read for a key.
///
/// Approvals: two to derive your age key, one more to sign your entry when
/// it changes, and one more before those when your own entry with a salt
/// gets a new age key.
pub fn onboard_plan(
    ctx: &mut Ctx,
    groups: &[String],
    name: Option<&str>,
    no_commit: bool,
    new_key: bool,
    yes: bool,
) -> Result<Onboarding, Error> {
    let before = ctx.ws.read(SOPS_YAML)?.ok_or(Error::NoSopsYaml)?;
    let sops = SopsYaml::parse(&before)?;
    let mut klavo = sops.klavo().cloned().ok_or(Error::NoKlavoSection)?;
    ensure_clean(ctx, &[SOPS_YAML.to_string()], no_commit)?;
    let people = klavo.people.clone();
    let me = resolve_me(ctx, &people)?;
    let name = pick_name(
        name,
        me.name.as_deref(),
        super::join::user_name().as_deref(),
    )?;
    let ssh = me.key.key.public_line();
    let listed = people.iter().find(|p| p.name == name);
    let salt = chosen_salt(listed, &ssh, new_key);
    let kept = keeps_listed_salt(listed, &salt);
    let yours = listed.filter(|p| p.ssh == ssh && !kept);
    // Without a terminal and without `--yes`, a question that is sure to
    // come is refused as soon as it is known, before more approvals.
    let unasked = !yes && !ctx.prompt.interactive();
    let needs_yes =
        |reencrypt: usize, alone: &[String], outside: Vec<String>| Error::OnboardNeedsYes {
            name: clean_line(&name).into_owned(),
            reencrypt,
            alone: alone.iter().map(|g| clean_line(g).into_owned()).collect(),
            outside: outside.iter().map(|p| clean_line(p).into_owned()).collect(),
        };
    let scanned = match yours {
        Some(_) => files::scan(ctx.ws, &sops)?,
        None => Vec::new(),
    };
    let mut not_held = match yours {
        Some(p) if p.salt.is_none() => Some(groups_with_files(&scanned, &klavo, &name)),
        _ => None,
    };
    if unasked
        && let Some((alone, _)) = &not_held
        && !alone.is_empty()
    {
        return Err(needs_yes(0, alone, Vec::new()));
    }

    // Your age key now, derived with your entry's salt: used only if it is
    // the one the entry lists.
    let mut old: Option<(Identity, String)> = None;
    if let Some(p) = yours
        && let Some(listed_salt) = &p.salt
    {
        let derived = ctx.unlock.derive(&me, listed_salt, &[], false)?;
        if derived.recipient == p.age && derived.ssh == p.ssh {
            old = Some((derived.identity.clone(), p.age.clone()));
        } else {
            not_held = Some(groups_with_files(&scanned, &klavo, &name));
        }
    }
    // A file that lists your current key is re-encrypted, or asked about
    // when it is outside Klavo's groups.
    if unasked {
        match (&old, &not_held) {
            (Some((_, old_age)), _) => {
                let reads = |f: &&files::SecretFile| f.recipients.contains(old_age);
                let reencrypt = scanned
                    .iter()
                    .filter(reads)
                    .filter(|f| f.managed())
                    .count();
                let mut outside: Vec<String> = scanned
                    .iter()
                    .filter(reads)
                    .filter(|f| !f.managed())
                    .map(|f| f.path.clone())
                    .collect();
                outside.sort();
                if reencrypt > 0 || !outside.is_empty() {
                    return Err(needs_yes(reencrypt, &[], outside));
                }
            }
            (None, Some((alone, _))) if !alone.is_empty() => {
                return Err(needs_yes(0, alone, Vec::new()));
            }
            _ => {}
        }
    }
    // An earlier sync's uncommitted files are `sync`'s to commit; said
    // before a new key is asked for.
    if old.is_some() && !no_commit {
        let up_to_date: Vec<String> = scanned
            .iter()
            .filter(|f| f.state == files::FileState::UpToDate && f.managed())
            .map(|f| f.path.clone())
            .collect();
        let (left, _) = sync::leftovers(ctx, &sops, &[], &up_to_date)?;
        if !left.is_empty() {
            return Err(Error::SyncLeftovers {
                files: left.iter().map(|p| clean_line(p).into_owned()).collect(),
            });
        }
    }

    let entry = if kept {
        // The proof covers the salt, so a valid entry's salt gives the age
        // key it lists; checked all the same before keeping it.
        let derived = ctx.unlock.derive(&me, &salt, &[], true)?;
        if listed.is_some_and(|p| p.age != derived.recipient) {
            return Err(Error::ProvenKeyMismatch {
                name: clean_line(&name).into_owned(),
            });
        }
        Entry::Kept
    } else {
        // Not checked against your listed keys: onboarding is how a wrong
        // listing is put right.
        let derived = ctx.unlock.derive(&me, &salt, &[], true)?;
        let (ssh, age, salt) = (
            derived.ssh.clone(),
            derived.recipient.clone(),
            derived.salt.clone(),
        );
        let proof = ctx.unlock.proof(&me, &age, &salt)?;
        Entry::Write {
            ssh,
            age,
            salt,
            proof,
        }
    };

    let what = match entry {
        Entry::Kept => {
            if groups.is_empty() {
                return Err(Error::NothingToDo {
                    what: format!(
                        "{name} is already listed with these keys: add `-g <group>` to join a group, or run `klavo status`"
                    ),
                });
            }
            format!("{name} was already listed")
        }
        Entry::Write {
            ssh: new_ssh,
            age,
            salt,
            proof,
        } => {
            if let Some(listed) = listed {
                // The same SSH key: you, with a new age key.
                let what = if listed.ssh == new_ssh {
                    format!("listed a new age key for {name}")
                } else {
                    format!("replaced {name}'s keys")
                };
                klavo.set_person_keys(&name, new_ssh, age, salt, Some(proof))?;
                what
            } else {
                klavo.add_person(Person {
                    name: name.clone(),
                    ssh: new_ssh,
                    age,
                    salt: Some(salt),
                    proof: Some(proof),
                })?;
                format!("added {name}")
            }
        }
    };
    grant_all(&mut klavo, &name, groups)?;
    let summary = format!("{what}{}", in_groups(groups));
    let after = sops.with_klavo(&klavo)?;

    let own = match (yours, old) {
        (None, _) => Own::No,
        (Some(_), Some((old, old_age))) => {
            let basis = basis(&after, &klavo, &name, &ssh, &old_age, &old)?;
            let plan = sync::survey_of(ctx, basis, no_commit)?.plan;
            // An earlier sync's uncommitted files are `sync`'s to commit.
            if !no_commit && !plan.leftovers.is_empty() {
                return Err(Error::SyncLeftovers {
                    files: plan
                        .leftovers
                        .iter()
                        .map(|p| clean_line(p).into_owned())
                        .collect(),
                });
            }
            // Like `sync`, never gives someone whose entry isn't valid
            // access; a file that lists their key already gives nothing new.
            require_proofs(
                klavo
                    .people
                    .iter()
                    .filter(|p| !p.proven())
                    .filter(|p| {
                        plan.files
                            .iter()
                            .any(|f| f.gains.iter().any(|a| a.key == p.age))
                    })
                    .map(|p| p.name.clone())
                    .collect(),
            )?;
            // Files to re-encrypt with changes of their own: refused now,
            // not after the question.
            let written: Vec<String> = plan
                .files
                .iter()
                .filter(|f| f.is_written(false))
                .map(|f| f.path.clone())
                .collect();
            ensure_clean(ctx, &written, no_commit)?;
            let files = stranded(ctx, &plan, &old_age)?;
            if !files.is_empty() {
                return Err(Error::WouldStrand { files });
            }
            let mut outside: Vec<String> = scanned
                .iter()
                .filter(|f| !f.managed() && f.recipients.contains(&old_age))
                .map(|f| f.path.clone())
                .collect();
            outside.sort();
            Own::Held {
                old,
                old_age,
                plan,
                outside,
            }
        }
        (Some(_), None) => {
            let (alone, shared) = not_held.unwrap_or_default();
            Own::NotHeld { alone, shared }
        }
    };
    Ok(Onboarding {
        name,
        ssh,
        no_commit,
        before,
        after,
        klavo,
        summary,
        own,
    })
}

/// What re-encrypting for the new `.sops.yaml` works from: `after`, your
/// previous age key `old_age` as yours (so it is a loss, whatever git's
/// history holds), and only `old` to decrypt with.
fn basis<'k>(
    after: &str,
    klavo: &Klavo,
    name: &str,
    ssh: &str,
    old_age: &str,
    old: &'k Identity,
) -> Result<Basis<'k>, Error> {
    Ok(Basis {
        cfg: SopsYaml::parse(after)?,
        klavo: klavo.clone(),
        former: vec![FormerMember {
            name: name.to_string(),
            age: old_age.to_string(),
            ssh: Some(ssh.to_string()),
        }],
        ids: Some(std::slice::from_ref(old)),
        // Checked against what the plan gives access to.
        check_proofs: false,
        name_variables: false,
    })
}

/// The files `plan` leaves alone that list `old_age`: nobody could read
/// them once your entry lists another age key. Cleaned for the terminal,
/// with why.
fn stranded(ctx: &Ctx, plan: &SyncPlan, old_age: &str) -> Result<Vec<(String, String)>, Error> {
    let lists = |path: &str| -> Result<bool, Error> {
        let text = match ctx.ws.read(path) {
            Ok(Some(text)) => text,
            // A link is refused, as sync does: it holds nothing Klavo touches.
            Ok(None) | Err(Error::Linked { .. }) => return Ok(false),
            Err(e) => return Err(e),
        };
        // A file whose recipients can't be read holds nothing for any key.
        Ok(Metadata::read(Format::from_path(Path::new(path)), &text)
            .is_ok_and(|meta| meta.age.iter().any(|s| s.recipient == old_age)))
    };
    let mut out = Vec::new();
    for (path, reason) in &plan.blocked {
        if lists(path)? {
            out.push((clean_line(path).into_owned(), reason.clone()));
        }
    }
    for path in &plan.unreadable {
        if lists(path)? {
            out.push((
                clean_line(path).into_owned(),
                "sops can't decrypt it with your age key, though the file lists it: restore it with git or from a backup".to_string(),
            ));
        }
    }
    out.sort();
    Ok(out)
}

/// How `name`'s own personal folder is named among the groups they're alone in.
const YOUR_PERSONAL_FOLDER: &str = "your personal folder";

/// The groups `name` is in that have files (`scanned`): those where they
/// are the only person, then their personal folder if it has files, and
/// the groups they share. Machines can't re-encrypt.
fn groups_with_files(
    scanned: &[files::SecretFile],
    klavo: &Klavo,
    name: &str,
) -> (Vec<String>, Vec<String>) {
    let has_files = |g: &str| scanned.iter().any(|f| f.group.as_deref() == Some(g));
    let is_person = |m: &str| klavo.people.iter().any(|p| p.name == m);
    let (mut alone, mut shared) = (Vec::new(), Vec::new());
    for g in &klavo.groups {
        if !g.members.iter().any(|m| m == name) || !has_files(&g.name) {
            continue;
        }
        if g.members.iter().any(|m| m != name && is_person(m)) {
            shared.push(g.name.clone());
        } else {
            alone.push(g.name.clone());
        }
    }
    alone.sort();
    shared.sort();
    // Nobody else can re-encrypt your personal files either.
    if scanned.iter().any(|f| f.owner.as_deref() == Some(name)) {
        alone.push(YOUR_PERSONAL_FOLDER.to_string());
    }
    (alone, shared)
}

/// Writes and commits what `onboarding` worked out, on a new
/// `klavo/onboard-<name>` branch: your entry and, when your own age key
/// changes and this run holds the one listed now, the files it reads,
/// re-encrypted for the new one. Every file is re-encrypted in memory
/// before anything is written. `.sops.yaml` and the files must be as they
/// were planned ([`Error::PlanChanged`]). If a write fails, the files
/// already written are put back.
pub fn onboard_apply(ctx: &mut Ctx, onboarding: Onboarding) -> Result<Onboarded, Error> {
    let o = onboarding;
    if ctx.ws.read(SOPS_YAML)?.as_deref() != Some(o.before.as_str()) {
        return Err(Error::PlanChanged);
    }
    let meta = ChangeMeta {
        action: "onboard".into(),
        name: o.name.clone(),
        message: format!("Onboard {}", o.name),
        no_commit: o.no_commit,
    };
    let sops_yaml = (SOPS_YAML.to_string(), o.after.clone());
    match &o.own {
        Own::Held {
            old, old_age, plan, ..
        } if plan.files.iter().any(|f| f.is_written(false)) => {
            let basis = basis(&o.after, &o.klavo, &o.name, &o.ssh, old_age, old)?;
            let now = sync::survey_of(ctx, basis, o.no_commit)?;
            if now.plan != *plan {
                return Err(Error::PlanChanged);
            }
            let texts = sync::reencrypt(
                ctx,
                &now.plan,
                &now.prepared,
                &o.klavo.people,
                Some(std::slice::from_ref(old)),
                false,
            )
            .map_err(|e| match e {
                Error::SyncFailed { failed, reason, .. } => Error::OnboardStopped {
                    failed,
                    reason,
                    left: Vec::new(),
                },
                other => other,
            })?;
            let originals: Vec<String> = now
                .plan
                .files
                .iter()
                .zip(&now.prepared)
                .filter(|(f, _)| f.is_written(false))
                .map(|(_, job)| job.text().to_string())
                .collect();
            let reencrypted: Vec<String> = texts.iter().map(|(p, _)| p.clone()).collect();
            let changed = write_all(ctx, meta, texts, originals, sops_yaml, o.summary)?;
            Ok(Onboarded {
                changed,
                reencrypted,
                teammates: Vec::new(),
            })
        }
        own => {
            let teammates = match own {
                Own::NotHeld { shared, .. } => shared.clone(),
                _ => Vec::new(),
            };
            let changed = write_and_publish(ctx, meta, vec![sops_yaml], o.summary)?;
            Ok(Onboarded {
                changed,
                reencrypted: Vec::new(),
                teammates,
            })
        }
    }
}

/// Writes the re-encrypted `texts` (whose content before is `originals`,
/// in the same order), then `.sops.yaml`, and commits them all. If a write
/// fails, the files already written are put back as they were.
fn write_all(
    ctx: &Ctx,
    meta: ChangeMeta,
    texts: Vec<(String, String)>,
    originals: Vec<String>,
    sops_yaml: (String, String),
    summary: String,
) -> Result<Changed, Error> {
    let mut paths: Vec<String> = texts.iter().map(|(p, _)| p.clone()).collect();
    paths.push(sops_yaml.0.clone());
    ensure_clean(ctx, &paths, meta.no_commit)?;
    let previous = Git::new(ctx.ws).current_branch()?;
    let before = ctx.ws.read(&sops_yaml.0)?.unwrap_or_default();
    let mut undo: Vec<(&str, &str)> = Vec::new();
    let all = texts
        .iter()
        .zip(&originals)
        .map(|((p, t), o)| (p.as_str(), t.as_str(), o.as_str()))
        .chain(std::iter::once((
            sops_yaml.0.as_str(),
            sops_yaml.1.as_str(),
            before.as_str(),
        )));
    for (path, text, original) in all {
        if let Err(e) = ctx.ws.write(path, text) {
            let reason = match e {
                Error::Io { source, .. } => format!("can't write it: {source}"),
                other => other.to_string(),
            };
            let left: Vec<String> = undo
                .iter()
                .filter(|(p, o)| ctx.ws.write(p, o).is_err())
                .map(|(p, _)| clean_line(p).into_owned())
                .collect();
            return Err(Error::OnboardStopped {
                failed: clean_line(path).into_owned(),
                reason,
                left,
            });
        }
        undo.push((path, original));
    }
    let published = publish(
        ctx,
        &Change {
            action: meta.action,
            name: meta.name,
            message: meta.message,
            paths,
            on_current_branch: false,
            no_commit: meta.no_commit,
        },
        previous,
    )?;
    Ok(Changed { summary, published })
}

/// [`onboard_plan`], then [`onboard_apply`], asking nothing: a front end
/// shows the plan and asks first.
pub fn onboard(
    ctx: &mut Ctx,
    groups: &[String],
    name: Option<&str>,
    no_commit: bool,
    new_key: bool,
) -> Result<Onboarded, Error> {
    let planned = onboard_plan(ctx, groups, name, no_commit, new_key, true)?;
    onboard_apply(ctx, planned)
}
