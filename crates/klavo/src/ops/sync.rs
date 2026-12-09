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
use super::config_change::{SOPS_YAML, ensure_clean, publish};
use crate::Error;
use crate::agent::AgentKey;
use crate::config::{Klavo, SopsYaml};
use crate::files::{self, FileState, effective_rules};
use crate::git::{Change, FormerMember, Git, Published};
use crate::term::clean_line;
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
    /// Up-to-date files an earlier sync re-encrypted but didn't commit;
    /// they join this sync's commit. Sorted.
    pub leftovers: Vec<String>,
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

/// Everyone who holds or held a key: the current `klavo:` section, and the
/// people and machines earlier committed versions listed.
struct Roster {
    klavo: Klavo,
    former: Vec<FormerMember>,
}

impl Roster {
    /// Whether anyone is or was listed with this key.
    fn knows(&self, key: &str) -> bool {
        self.klavo.people.iter().any(|p| p.age == key)
            || self.klavo.machines.iter().any(|m| m.age == key)
            || self.former.iter().any(|f| f.age == key)
    }

    fn access_of(&self, key: &str) -> Access {
        let person = |name: &str, ssh: &str| {
            (
                name.to_string(),
                MemberKind::Person {
                    fingerprint: fingerprint_of(ssh),
                },
            )
        };
        let (who, kind) = if let Some(p) = self.klavo.people.iter().find(|p| p.age == key) {
            person(&p.name, &p.ssh)
        } else if let Some(m) = self.klavo.machines.iter().find(|m| m.age == key) {
            (m.name.clone(), MemberKind::Machine)
        } else if let Some(f) = self.former.iter().find(|f| f.age == key) {
            match &f.ssh {
                Some(ssh) => person(&f.name, ssh),
                None => (f.name.clone(), MemberKind::Machine),
            }
        } else {
            (key.to_string(), MemberKind::Unknown)
        };
        Access {
            who,
            kind,
            key: key.to_string(),
        }
    }
}

/// What a file's group asks of it.
struct Target {
    group: String,
    rules: Rules,
    /// The members' keys, in member order.
    members: Vec<String>,
    /// Keys in the file that nobody is or was listed with.
    unknown: Vec<String>,
}

/// The group's members and rules for a file in a group Klavo manages.
fn target(
    cfg: &SopsYaml,
    roster: &Roster,
    path: &str,
    file: &SopsFile,
) -> Result<Option<Target>, Error> {
    let Some(rule) = cfg.rule_for(path)? else {
        return Ok(None);
    };
    let Some(group) = roster.klavo.group_for(path).map(|g| g.name.clone()) else {
        return Ok(None);
    };
    if rule.group.as_ref() != Some(&group) {
        return Ok(None);
    }
    let mut unknown: Vec<String> = Vec::new();
    for key in file.recipients() {
        if !roster.knows(&key) && !unknown.contains(&key) {
            unknown.push(key);
        }
    }
    Ok(Some(Target {
        members: roster.klavo.recipients(&group),
        rules: effective_rules(rule),
        group,
        unknown,
    }))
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
pub(super) enum Problem {
    /// None of your keys is a recipient.
    NotMine,
    Broken(String),
}

/// Fixed text per error: klavo-sops's messages can quote the file.
pub(super) fn sops_reason(e: &klavo_sops::Error) -> &'static str {
    use klavo_sops::Error as E;
    match e {
        E::NotARecipient => {
            "none of your keys is one of its recipients: ask someone who can read it to run `klavo sync`"
        }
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
    let format = Format::from_path(Path::new(path));
    if matches!(format, Format::Ini | Format::Binary) {
        return Err(not_sops());
    }
    let text = ws
        .read(path)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "it no longer exists".to_string())?;
    SopsFile::parse(format, &text).map_err(|e| sops_reason(&e).to_string())
}

/// Decrypts with the first of `ids` that is a recipient.
pub(super) fn open<'a>(
    file: &SopsFile,
    ids: &'a [Identity],
) -> Result<(PlainDoc, &'a Identity), Problem> {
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
            clean_line(&path.join("."))
        ),
        Spot::Comment(path) if path.is_empty() => "a comment at the top of the file is encrypted now, but its group's rules would store it in plain text: remove or move the comment, then run `klavo sync` again".to_string(),
        Spot::Comment(path) => format!(
            "a comment under `{}` is encrypted now, but its group's rules would store it in plain text: remove or move the comment, then run `klavo sync` again",
            clean_line(&path.join("."))
        ),
    }
}

/// How to bring a file Klavo can't re-encrypt in line with its group by hand.
/// `path` is already cleaned.
pub(crate) fn other_format_reason(path: &str) -> String {
    format!(
        "Klavo 0.1 can't re-encrypt this format: .sops.yaml already lists its group's members, so run `sops updatekeys {path}` to give it their keys, then `sops rotate -i {path}` for a new data key; or convert it to .yaml, .json or .env"
    )
}

fn again(reason: &str) -> String {
    format!("{reason}, then run `klavo sync` again")
}

/// A file in the plan, with what `apply` needs to re-encrypt it.
struct Prepared {
    file: SopsFile,
    /// The group's member keys, in member order.
    members: Vec<String>,
    rules: Rules,
}

/// Refuses to encrypt for anyone while a person's entry has no valid proof
/// that their SSH key vouches for their age key: a hand edit of
/// `.sops.yaml` can change an age key, or list someone's SSH key with
/// another's age key, but can't make the proof.
fn check_proofs(klavo: &Klavo) -> Result<(), Error> {
    require_proofs(klavo.unproven())
}

/// [`Error::Unproven`] unless `names`, the people found without a valid
/// proof, is empty.
pub(super) fn require_proofs(names: Vec<String>) -> Result<(), Error> {
    if names.is_empty() {
        Ok(())
    } else {
        Err(Error::Unproven {
            names: cleaned(&names),
        })
    }
}

/// What `survey` found.
struct Survey {
    plan: SyncPlan,
    /// Per planned file (same order), what re-encrypting it needs.
    prepared: Vec<Prepared>,
}

/// The up-to-date files of Klavo's groups that git reports as changed and
/// that an earlier sync re-encrypted but couldn't commit: their committed
/// version needed a sync, and, apart, any other changed one. The caller
/// refuses those unless `no_commit` once it is clear that something will be
/// committed, so that a commit never takes in a change nobody was shown.
fn leftovers(
    ctx: &Ctx,
    cfg: &SopsYaml,
    former: &[FormerMember],
    up_to_date: &[String],
) -> Result<(Vec<String>, Vec<String>), Error> {
    let git = Git::new(ctx.ws);
    let former: Vec<String> = former.iter().map(|f| f.age.clone()).collect();
    let mut left = Vec::new();
    let mut other = Vec::new();
    for path in git.modified(up_to_date)? {
        let committed = match git.at_head(&path)? {
            Some(text) => files::state_of_text(cfg, &former, &path, &text)?,
            None => None,
        };
        match committed {
            Some(FileState::NeedsSync { .. } | FileState::UnknownRecipients { .. }) => {
                left.push(path)
            }
            _ => other.push(path),
        }
    }
    Ok((left, other))
}

/// The plan and what re-encrypting each planned file needs.
fn survey(ctx: &mut Ctx, no_commit: bool) -> Result<Survey, Error> {
    let (cfg, klavo) = load(ctx)?;
    check_proofs(&klavo)?;
    let former = Git::new(ctx.ws).former_members()?;
    let scanned = files::scan(ctx.ws, &cfg)?;
    let up_to_date: Vec<String> = scanned
        .iter()
        .filter(|f| f.state == FileState::UpToDate && f.group.is_some())
        .map(|f| f.path.clone())
        .collect();
    let (leftovers, other) = leftovers(ctx, &cfg, &former, &up_to_date)?;
    // Changes that sync would commit along with its own are refused. With
    // nothing to commit they are none of its business. Either way before
    // anything is decrypted, so a refusal asks for nothing.
    let dirty = || Error::Dirty {
        files: cleaned(&other),
    };
    if !no_commit && !other.is_empty() && !leftovers.is_empty() {
        return Err(dirty());
    }
    let roster = Roster { klavo, former };
    let mut out = SyncPlan {
        leftovers,
        ..SyncPlan::default()
    };
    let mut prepared: Vec<(FilePlan, Prepared)> = Vec::new();
    let mut ids: Option<Vec<Identity>> = None;
    for f in scanned {
        let path = f.path;
        match f.state {
            FileState::UpToDate if f.group.is_some() => continue,
            FileState::Plaintext => {
                let reason = Error::PlaintextInGroup {
                    path: clean_line(&path).into_owned(),
                }
                .to_string();
                out.blocked.push((path, reason));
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
            FileState::NonAge if f.group.is_some() => {
                out.blocked.push((
                    path,
                    "it is also encrypted for KMS or PGP keys, which Klavo doesn't manage: update its recipients with sops, or move it out of its group's paths".to_string(),
                ));
                continue;
            }
            // Klavo can't re-encrypt INI and whole-file (binary) files yet.
            FileState::NeedsSync { .. } | FileState::UnknownRecipients { .. }
                if matches!(f.format, Format::Ini | Format::Binary) =>
            {
                let shown = clean_line(&path).into_owned();
                out.blocked.push((path, other_format_reason(&shown)));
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
        let Some(t) = target(&cfg, &roster, &path, &file)? else {
            continue;
        };
        let have = file.recipients();
        let gains: Vec<Access> = t
            .members
            .iter()
            .filter(|k| !have.contains(k))
            .map(|k| roster.access_of(k))
            .collect();
        // Everyone listed now or before who isn't a member any more.
        let mut loses: Vec<Access> = Vec::new();
        for k in &have {
            if !t.members.contains(k)
                && !t.unknown.contains(k)
                && !loses.iter().any(|a| &a.key == k)
            {
                loses.push(roster.access_of(k));
            }
        }
        let rules_change = file.metadata.rules != t.rules;
        if gains.is_empty() && loses.is_empty() && !rules_change && t.unknown.is_empty() {
            continue;
        }
        if t.rules.validate().is_err() {
            out.blocked.push((
                path,
                again(
                    "its group's encryption rules in .sops.yaml can't be used: fix that rule in .sops.yaml",
                ),
            ));
            continue;
        }
        // A file needs re-encrypting: that will be committed.
        if !no_commit && !other.is_empty() {
            return Err(dirty());
        }
        let ids = match &mut ids {
            Some(ids) => ids,
            none => none.insert(ctx.unlock.identities(
                &roster.klavo.people,
                ctx.key,
                &mut *ctx.prompt,
            )?),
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
        prepared.push((
            FilePlan {
                path,
                group: t.group,
                new_data_key: rules_change || !loses.is_empty(),
                gains,
                loses,
                unknown: t.unknown,
                rules_change,
            },
            Prepared {
                file,
                members: t.members,
                rules: t.rules,
            },
        ));
    }
    prepared.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    out.unreadable.sort();
    out.blocked.sort();
    let (files, prepared) = prepared.into_iter().unzip();
    out.files = files;
    Ok(Survey {
        plan: out,
        prepared,
    })
}

/// Works out what `sync` would change. Decrypts the files that change (one
/// approval, only if there are any) to check that they can be read and that
/// new rules wouldn't expose a value. Writes nothing.
///
/// A key that an earlier committed `.sops.yaml` listed for a person or
/// machine who is no longer a member is a loss, not an unknown key.
///
/// Up-to-date files that an earlier sync re-encrypted but didn't commit are
/// [`SyncPlan::leftovers`]. Unless `no_commit`, when files need
/// re-encrypting or there are leftovers, any other uncommitted change to a
/// file of Klavo's groups is refused ([`Error::Dirty`]) before anything is
/// decrypted. With nothing to do, such changes are left alone.
pub fn plan(ctx: &mut Ctx, no_commit: bool) -> Result<SyncPlan, Error> {
    survey(ctx, no_commit).map(|s| s.plan)
}

impl FilePlan {
    /// Whether [`apply`] writes this file. A file whose only change would
    /// be dropping unknown keys is left alone unless they are dropped.
    pub fn is_written(&self, drop_unknown: bool) -> bool {
        writes(self, drop_unknown).is_some()
    }
}

/// Whether `apply` writes this file, and whether with a new data key.
fn writes(f: &FilePlan, drop_unknown: bool) -> Option<bool> {
    let drops = drop_unknown && !f.unknown.is_empty();
    let rotate = f.new_data_key || drops;
    (rotate || !f.gains.is_empty()).then_some(rotate)
}

fn failed(written: &[String], path: &str, reason: String) -> Error {
    Error::SyncFailed {
        written: cleaned(written),
        failed: clean_line(path).into_owned(),
        reason,
    }
}

fn cleaned(paths: &[String]) -> Vec<String> {
    paths.iter().map(|p| clean_line(p).into_owned()).collect()
}

/// Re-encrypts the plan's files for their groups, in path order, then
/// commits them: on a new `klavo/sync-<date>` branch when on the default
/// branch, else on the current branch. Unknown keys stay recipients unless
/// `drop_unknown`; a file whose only change would be dropping them is left
/// alone otherwise.
///
/// Before writing, the plan is worked out again and must equal `plan` (what
/// the person confirmed); otherwise [`Error::PlanChanged`]. Its leftovers
/// join the commit. Every file is
/// encrypted before the first is written. If a write fails, the files
/// already written stay (each write is atomic) and nothing is committed.
pub fn apply(
    ctx: &mut Ctx,
    plan: &SyncPlan,
    drop_unknown: bool,
    no_commit: bool,
) -> Result<Synced, Error> {
    let mut paths: Vec<&str> = plan
        .files
        .iter()
        .filter(|f| writes(f, drop_unknown).is_some())
        .map(|f| f.path.as_str())
        .collect();
    paths.sort();
    if paths.is_empty() && (no_commit || plan.leftovers.is_empty()) {
        return Ok(Synced {
            written: Vec::new(),
            published: None,
        });
    }
    let mut check: Vec<String> = paths.iter().map(|p| p.to_string()).collect();
    check.push(SOPS_YAML.to_string());
    ensure_clean(ctx, &check, no_commit)?;

    // Where to commit is settled before anything is written.
    let on_current_branch = if no_commit {
        false
    } else {
        let git = Git::new(ctx.ws);
        match git.current_branch()? {
            Some(branch) => branch != git.default_branch()?,
            None => false,
        }
    };

    let Survey {
        plan: now,
        prepared,
    } = survey(ctx, no_commit)?;
    if now != *plan {
        return Err(Error::PlanChanged);
    }

    // Everything is encrypted before anything is written.
    let people = load(ctx)?.1.people;
    let ids = ctx.unlock.identities(&people, ctx.key, &mut *ctx.prompt)?;
    let mut texts: Vec<(&str, String)> = Vec::with_capacity(paths.len());
    for (f, job) in now.files.iter().zip(&prepared) {
        let Some(rotate) = writes(f, drop_unknown) else {
            continue;
        };
        let fail = |reason: &str| failed(&[], &f.path, reason.to_string());
        let mut recipients = job.members.clone();
        if !drop_unknown {
            recipients.extend(f.unknown.iter().cloned());
        }
        let (doc, id) = open(&job.file, &ids).map_err(|p| match p {
            Problem::NotMine => fail(sops_reason(&klavo_sops::Error::NotARecipient)),
            Problem::Broken(reason) => fail(&reason),
        })?;
        let new = if rotate {
            SopsFile::encrypt(&doc, &job.rules, &recipients, ctx.now)
        } else {
            job.file.rewrap(id, &recipients)
        }
        .map_err(|e| fail(sops_reason(&e)))?;
        texts.push((&f.path, new.to_string()));
    }

    let previous = Git::new(ctx.ws).current_branch()?;
    let mut written: Vec<String> = Vec::new();
    for (path, text) in &texts {
        if let Err(e) = ctx.ws.write(path, text) {
            // The error's own next step would compete with `SyncFailed`'s.
            let reason = match e {
                Error::Io { source, .. } => format!("can't write it: {source}"),
                other => other.to_string(),
            };
            return Err(failed(&written, path, reason));
        }
        written.push(path.to_string());
    }
    if no_commit {
        return Ok(Synced {
            written,
            published: None,
        });
    }

    // Files an earlier run re-encrypted but couldn't commit count as up
    // to date now; they go into this commit too.
    let mut paths = written.clone();
    paths.extend(now.leftovers.iter().cloned());
    let published = publish(
        ctx,
        &Change {
            action: "sync".into(),
            name: date(ctx.now),
            message: COMMIT_MESSAGE.into(),
            paths,
            on_current_branch,
            no_commit,
        },
        previous,
    )?;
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
