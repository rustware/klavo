//! `sync`: re-encrypts secret files so each matches its group's members and
//! rules. [`plan`] works out what would change; [`apply`] does it.
//!
//! A file that only gains recipients keeps its data key (re-wrapped); any
//! loss, and any change of rules, means a new data key. Paths in the plan
//! are as git lists them: clean them before showing them.

use std::path::Path;

use age::x25519::Identity;
use klavo_sops::{Entry, Format, Node, PlainDoc, Rules, SopsFile};

use super::Ctx;
use super::config_change::{SOPS_YAML, ensure_clean};
use crate::Error;
use crate::agent::AgentKey;
use crate::config::{Klavo, SopsYaml};
use crate::files::{self, FileState, effective_rules};
use crate::git::{Change, Git, Published};
use crate::term::clean;
use crate::workspace::Workspace;

/// What kind of member a key belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemberKind {
    /// `fingerprint` is their SSH key's, as `ssh-keygen -l` prints it (`SHA256:…`).
    Person {
        fingerprint: String,
    },
    Machine,
    /// No person or machine has this key.
    Unknown,
}

/// A key that gains or loses access to a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    /// The person's or machine's name; the key itself when nobody has it.
    pub who: String,
    pub kind: MemberKind,
    /// `age1…`
    pub key: String,
}

/// What `sync` would do to one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePlan {
    pub path: String,
    pub group: String,
    pub gains: Vec<Access>,
    pub loses: Vec<Access>,
    /// Keys in the file that no person or machine has. Kept unless dropped.
    pub unknown: Vec<String>,
    /// Whether the file gets a new data key (without dropping unknown keys).
    pub new_data_key: bool,
    /// Whether the file's encryption rules change to its group's.
    pub rules_change: bool,
}

/// What `sync` would do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncPlan {
    /// Sorted by path.
    pub files: Vec<FilePlan>,
    /// Files that need re-encrypting but that none of your keys can read.
    pub unreadable: Vec<String>,
    /// Files `sync` won't touch, with why (already cleaned for the terminal).
    pub blocked: Vec<(String, String)>,
}

/// What `apply` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Synced {
    /// The files re-encrypted, in the order they were written.
    pub written: Vec<String>,
    /// `None` when nothing was written or with `no_commit`.
    pub published: Option<Published>,
}

const COMMIT_MESSAGE: &str = "Re-encrypt secret files for their groups";

/// What a file's group asks of it.
struct Target {
    group: String,
    rules: Rules,
    /// The members' keys, in member order.
    members: Vec<String>,
    /// Keys in the file that no person or machine has.
    unknown: Vec<String>,
}

/// The group's members and rules for a file in a group Klavo manages.
fn target(
    cfg: &SopsYaml,
    klavo: &Klavo,
    path: &str,
    file: &SopsFile,
) -> Result<Option<Target>, Error> {
    let Some(rule) = cfg.rule_for(path)? else {
        return Ok(None);
    };
    let Some(group) = klavo.group_for(path).map(|g| g.name.clone()) else {
        return Ok(None);
    };
    if rule.group.as_ref() != Some(&group) {
        return Ok(None);
    }
    let known: Vec<&str> = klavo
        .people
        .iter()
        .map(|p| p.age.as_str())
        .chain(klavo.machines.iter().map(|m| m.age.as_str()))
        .collect();
    let mut unknown: Vec<String> = Vec::new();
    for key in file.recipients() {
        if !known.contains(&key.as_str()) && !unknown.contains(&key) {
            unknown.push(key);
        }
    }
    Ok(Some(Target {
        members: klavo.recipients(&group),
        rules: effective_rules(rule),
        group,
        unknown,
    }))
}

fn access_of(klavo: &Klavo, key: &str) -> Access {
    let (who, kind) = if let Some(p) = klavo.people.iter().find(|p| p.age == key) {
        (
            p.name.clone(),
            MemberKind::Person {
                fingerprint: fingerprint_of(&p.ssh),
            },
        )
    } else if let Some(m) = klavo.machines.iter().find(|m| m.age == key) {
        (m.name.clone(), MemberKind::Machine)
    } else {
        (key.to_string(), MemberKind::Unknown)
    };
    Access {
        who,
        kind,
        key: key.to_string(),
    }
}

/// The fingerprint of an `ssh-ed25519 AAAA…` line, as agents' keys have it.
fn fingerprint_of(ssh: &str) -> String {
    // `.sops.yaml` was validated, so every person's SSH key parses.
    match ssh_key::PublicKey::from_openssh(ssh).and_then(|k| k.to_bytes()) {
        Ok(blob) => AgentKey {
            blob,
            comment: String::new(),
        }
        .fingerprint(),
        Err(_) => "SHA256:?".to_string(),
    }
}

fn load(ctx: &Ctx) -> Result<(SopsYaml, Klavo), Error> {
    let cfg = ctx.ws.load()?.ok_or(Error::NoSopsYaml)?;
    let klavo = cfg.klavo().cloned().ok_or(Error::NoKlavoSection)?;
    Ok((cfg, klavo))
}

/// Why a file can't be opened, without anything from the file.
enum Problem {
    /// None of your keys is a recipient.
    NotMine,
    Broken(String),
}

/// Fixed text per error: klavo-sops's messages can quote the file.
fn sops_reason(e: &klavo_sops::Error) -> &'static str {
    use klavo_sops::Error as E;
    match e {
        E::NotARecipient => "none of your keys is one of its recipients",
        E::MacMismatch => {
            "its values don't match its checksum (MAC): it was changed by hand or damaged; restore it with git"
        }
        E::Decrypt { .. } => {
            "a value in it can't be decrypted: it was damaged or moved from another key; restore it with git"
        }
        E::InvalidRules(_) => {
            "its group's encryption rules in .sops.yaml can't be used for it; fix that rule in .sops.yaml"
        }
        E::Age(_) => "a recipient's age key can't be used; check the keys in .sops.yaml",
        E::Parse { .. } | E::NoMetadata | E::Unsupported(_) => {
            "it isn't a SOPS file Klavo can read; restore it with git"
        }
    }
}

/// The file as it is now, or why it can't be read.
fn read_sops(ws: &Workspace, path: &str) -> Result<SopsFile, String> {
    let not_sops = || sops_reason(&klavo_sops::Error::NoMetadata).to_string();
    let format = Format::from_path(Path::new(path)).ok_or_else(not_sops)?;
    let text = ws
        .read(path)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "it no longer exists".to_string())?;
    SopsFile::parse(format, &text).map_err(|e| sops_reason(&e).to_string())
}

/// Decrypts with the first of `ids` that is a recipient.
fn open<'a>(file: &SopsFile, ids: &'a [Identity]) -> Result<(PlainDoc, &'a Identity), Problem> {
    for id in ids {
        match file.decrypt(id) {
            Ok(doc) => return Ok((doc, id)),
            Err(klavo_sops::Error::NotARecipient) => continue,
            Err(e) => return Err(Problem::Broken(sops_reason(&e).into())),
        }
    }
    Err(Problem::NotMine)
}

/// Where in a document a value or comment is.
#[derive(Debug, PartialEq)]
enum Spot {
    Value(Vec<String>),
    Comment(Vec<String>),
}

/// The first value or comment `old` encrypts that `new` would leave in
/// plain text. Walks the tree the way klavo-sops's walker does, with the
/// same comments stack, so both rule sets see what encryption would see.
fn exposed(tree: &Node, old: &Rules, new: &Rules) -> Option<Spot> {
    find_exposed(tree, &mut Vec::new(), &mut Vec::new(), old, new)
}

fn find_exposed(
    node: &Node,
    path: &mut Vec<String>,
    comments: &mut Vec<Vec<String>>,
    old: &Rules,
    new: &Rules,
) -> Option<Spot> {
    match node {
        Node::Scalar(s) => {
            // Nulls and empty strings are never encrypted.
            let has_value = !s.sops_bytes().is_empty();
            (has_value
                && old.encrypted(path, comments, false)
                && !new.encrypted(path, comments, false))
            .then(|| Spot::Value(path.clone()))
        }
        Node::Map(entries) | Node::List(entries) => {
            comments.push(Vec::new());
            for i in visit_order(entries) {
                let found = match &entries[i] {
                    Entry::Pair(key, value) => {
                        path.push(key.clone());
                        let found = find_exposed(value, path, comments, old, new);
                        path.pop();
                        clear_level(comments);
                        found
                    }
                    Entry::Item(value) => {
                        let found = find_exposed(value, path, comments, old, new);
                        clear_level(comments);
                        found
                    }
                    Entry::Comment(c) => {
                        if let Some(level) = comments.last_mut() {
                            level.push(c.text.clone());
                        }
                        (old.encrypted(path, comments, true)
                            && !new.encrypted(path, comments, true))
                        .then(|| Spot::Comment(path.clone()))
                    }
                };
                if found.is_some() {
                    return found;
                }
            }
            comments.pop();
            None
        }
    }
}

fn clear_level(comments: &mut [Vec<String>]) {
    if let Some(level) = comments.last_mut() {
        level.clear();
    }
}

/// The walker's order: file order, except that inline comments come before
/// the entry they follow.
fn visit_order(entries: &[Entry]) -> Vec<usize> {
    let mut groups: Vec<(Option<usize>, Vec<usize>)> = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        match (e, groups.last_mut()) {
            (Entry::Comment(c), Some((Some(_), inline))) if c.inline => inline.push(i),
            (Entry::Comment(_), _) => groups.push((None, vec![i])),
            _ => groups.push((Some(i), Vec::new())),
        }
    }
    groups
        .into_iter()
        .flat_map(|(owner, inline)| inline.into_iter().chain(owner))
        .collect()
}

fn exposed_reason(spot: &Spot) -> String {
    match spot {
        Spot::Value(path) => format!(
            "`{}` is encrypted now, but its group's rules would store it in plain text: rename the key or move it to another file, then run `klavo sync` again",
            clean(&path.join("."))
        ),
        Spot::Comment(path) if path.is_empty() => "a comment at the top of the file is encrypted now, but its group's rules would store it in plain text: remove or move the comment, then run `klavo sync` again".to_string(),
        Spot::Comment(path) => format!(
            "a comment under `{}` is encrypted now, but its group's rules would store it in plain text: remove or move the comment, then run `klavo sync` again",
            clean(&path.join("."))
        ),
    }
}

fn again(reason: &str) -> String {
    format!("{reason}, then run `klavo sync` again")
}

/// Works out what `sync` would change. Decrypts the files that change (one
/// approval, only if there are any) to check that they can be read and that
/// new rules wouldn't expose a value. Writes nothing.
pub fn plan(ctx: &mut Ctx) -> Result<SyncPlan, Error> {
    let (cfg, klavo) = load(ctx)?;
    let mut out = SyncPlan::default();
    let mut ids: Option<Vec<Identity>> = None;
    for f in files::scan(ctx.ws, &cfg)? {
        let path = f.path;
        match f.state {
            FileState::Plaintext => {
                out.blocked.push((
                    path,
                    again("it isn't encrypted: encrypt it with sops, or move it out of its group's paths"),
                ));
                continue;
            }
            FileState::Unreadable { reason } => {
                out.blocked.push((
                    path,
                    again(&format!(
                        "it can't be read ({reason}): fix it or restore it with git"
                    )),
                ));
                continue;
            }
            FileState::NeedsSync { .. } | FileState::UnknownRecipients { .. } => {}
            _ => continue,
        }
        let file = match read_sops(ctx.ws, &path) {
            Ok(file) => file,
            Err(reason) => {
                out.blocked.push((path, again(&reason)));
                continue;
            }
        };
        let Some(t) = target(&cfg, &klavo, &path, &file)? else {
            continue;
        };
        let have = file.recipients();
        let gains: Vec<Access> = t
            .members
            .iter()
            .filter(|k| !have.contains(k))
            .map(|k| access_of(&klavo, k))
            .collect();
        let mut loses: Vec<Access> = Vec::new();
        for k in &have {
            if !t.members.contains(k)
                && !t.unknown.contains(k)
                && !loses.iter().any(|a| &a.key == k)
            {
                loses.push(access_of(&klavo, k));
            }
        }
        let rules_change = file.metadata.rules != t.rules;
        if gains.is_empty() && loses.is_empty() && !rules_change && t.unknown.is_empty() {
            continue;
        }
        if t.rules.validate().is_err() {
            out.blocked.push((
                path,
                again("its group's encryption rules in .sops.yaml can't be used: fix that rule in .sops.yaml"),
            ));
            continue;
        }
        let ids = match &mut ids {
            Some(ids) => ids,
            none => none.insert(
                ctx.unlock
                    .identities(&klavo.people, ctx.key, &mut *ctx.prompt)?,
            ),
        };
        let doc = match open(&file, ids) {
            Ok((doc, _)) => doc,
            Err(Problem::NotMine) => {
                out.unreadable.push(path);
                continue;
            }
            Err(Problem::Broken(reason)) => {
                out.blocked.push((path, again(&reason)));
                continue;
            }
        };
        if rules_change {
            if let Some(spot) = exposed(&doc.tree, &file.metadata.rules, &t.rules) {
                out.blocked.push((path, exposed_reason(&spot)));
                continue;
            }
        }
        out.files.push(FilePlan {
            path,
            group: t.group,
            new_data_key: rules_change || !loses.is_empty(),
            gains,
            loses,
            unknown: t.unknown,
            rules_change,
        });
    }
    out.files.sort_by(|a, b| a.path.cmp(&b.path));
    out.unreadable.sort();
    out.blocked.sort();
    Ok(out)
}

/// One file `apply` rewrites.
struct Job {
    path: String,
    file: SopsFile,
    recipients: Vec<String>,
    rules: Rules,
    rotate: bool,
}

fn failed(written: &[String], path: &str, reason: String) -> Error {
    Error::SyncFailed {
        written: written.iter().map(|p| clean(p).into_owned()).collect(),
        failed: clean(path).into_owned(),
        reason,
    }
}

/// Re-encrypts the plan's files for their groups, in path order, then
/// commits them: on a new `klavo/sync-<date>` branch when on the default
/// branch, else on the current branch. Unknown keys stay recipients unless
/// `drop_unknown`; a file whose only change would be dropping them is left
/// alone otherwise. Every file is encrypted before the first is written;
/// if a write fails, the files already written stay (each write is atomic)
/// and nothing is committed.
pub fn apply(
    ctx: &mut Ctx,
    plan: &SyncPlan,
    drop_unknown: bool,
    no_commit: bool,
) -> Result<Synced, Error> {
    let (cfg, klavo) = load(ctx)?;
    let mut paths: Vec<&str> = plan.files.iter().map(|f| f.path.as_str()).collect();
    paths.sort();
    paths.dedup();

    // Which files change, from their metadata alone.
    let mut jobs: Vec<Job> = Vec::new();
    for path in paths {
        let file = read_sops(ctx.ws, path).map_err(|reason| failed(&[], path, reason))?;
        let Some(t) = target(&cfg, &klavo, path, &file)? else {
            return Err(failed(
                &[],
                path,
                "it no longer belongs to a group Klavo manages".into(),
            ));
        };
        let have = file.recipients();
        let mut recipients = t.members;
        if !drop_unknown {
            recipients.extend(t.unknown);
        }
        let rules_change = file.metadata.rules != t.rules;
        let rotate = rules_change || have.iter().any(|k| !recipients.contains(k));
        let grows = recipients.iter().any(|k| !have.contains(k));
        if rotate || grows {
            jobs.push(Job {
                path: path.to_string(),
                file,
                recipients,
                rules: t.rules,
                rotate,
            });
        }
    }
    if jobs.is_empty() {
        return Ok(Synced {
            written: Vec::new(),
            published: None,
        });
    }

    let mut check: Vec<String> = jobs.iter().map(|j| j.path.clone()).collect();
    check.push(SOPS_YAML.to_string());
    ensure_clean(ctx, &check, no_commit)?;

    // Everything is encrypted before anything is written.
    let ids = ctx
        .unlock
        .identities(&klavo.people, ctx.key, &mut *ctx.prompt)?;
    let mut texts: Vec<(&str, String)> = Vec::with_capacity(jobs.len());
    for job in &jobs {
        let fail = |reason: &str| failed(&[], &job.path, reason.to_string());
        let (doc, id) = open(&job.file, &ids).map_err(|p| match p {
            Problem::NotMine => fail(sops_reason(&klavo_sops::Error::NotARecipient)),
            Problem::Broken(reason) => fail(&reason),
        })?;
        let new = if job.rotate {
            if let Some(spot) = exposed(&doc.tree, &job.file.metadata.rules, &job.rules) {
                return Err(fail(&exposed_reason(&spot)));
            }
            SopsFile::encrypt(&doc, &job.rules, &job.recipients, ctx.now)
        } else {
            job.file.rewrap(id, &job.recipients)
        }
        .map_err(|e| fail(sops_reason(&e)))?;
        texts.push((&job.path, new.to_string()));
    }

    let mut written: Vec<String> = Vec::new();
    for (path, text) in &texts {
        if let Err(e) = ctx.ws.write(path, text) {
            return Err(failed(&written, path, e.to_string()));
        }
        written.push(path.to_string());
    }
    if no_commit {
        return Ok(Synced {
            written,
            published: None,
        });
    }

    let git = Git::new(ctx.ws);
    let on_default = match git.current_branch()? {
        Some(branch) => branch == git.default_branch()?,
        None => true,
    };
    let published = git.publish(&Change {
        action: "sync".into(),
        name: date(ctx.now),
        message: COMMIT_MESSAGE.into(),
        paths: written.clone(),
        on_current_branch: !on_default,
        no_commit,
    })?;
    Ok(Synced {
        written,
        published: Some(published),
    })
}

/// `YYYY-MM-DD`.
fn date(now: time::OffsetDateTime) -> String {
    let d = now.date();
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(src: &str) -> Node {
        PlainDoc::parse(Format::Yaml, src).unwrap().tree
    }

    fn rules(f: impl FnOnce(&mut Rules)) -> Rules {
        let mut r = Rules::default();
        f(&mut r);
        r
    }

    fn path(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn exposes_values_and_comments() {
        let data_only = rules(|r| r.encrypted_regex = Some("^data$".into()));
        let default = Rules::sops_default();
        assert_eq!(
            exposed(&tree("data:\n  a: 1\nname: x\n"), &default, &data_only),
            Some(Spot::Value(path(&["name"])))
        );
        // sops encrypts comments by default; `encrypted_regex` leaves a
        // top-level one in plain text.
        assert_eq!(
            exposed(&tree("# note\ndata:\n  a: 1\n"), &default, &data_only),
            Some(Spot::Comment(Vec::new()))
        );
        assert_eq!(
            exposed(&tree("data:\n  a: 1\nname: x\n"), &data_only, &default),
            None
        );
        // Empty values hold nothing to expose.
        assert_eq!(
            exposed(&tree("name: ''\nother:\n"), &default, &data_only),
            None
        );
    }

    #[test]
    fn expose_check_follows_the_comments_stack() {
        let marked = rules(|r| r.encrypted_comment_regex = Some("enc".into()));
        let src = "# enc\npassword: x\nuser: y\n";
        // Under `marked`, only `password` (below the marker) is encrypted.
        assert_eq!(exposed(&tree(src), &marked, &Rules::sops_default()), None);
        let user_only = rules(|r| r.encrypted_regex = Some("^user$".into()));
        assert_eq!(
            exposed(&tree(src), &marked, &user_only),
            Some(Spot::Value(path(&["password"])))
        );
    }
}
