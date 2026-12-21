//! `sync`: re-encrypts secret files so each matches its group's members and
//! rules. [`plan`] works out what would change; [`apply`] does it.
//!
//! Every file goes through `sops`, whatever its format. A file that only
//! gains recipients keeps its data key and every encrypted value as it is
//! (`sops updatekeys`); any loss, and any change of rules, means a new data
//! key (decrypt, then encrypt). Paths in the plan are as git lists them:
//! clean them before showing them.

use age::x25519::Identity;

use super::Ctx;
use super::config_change::{SOPS_YAML, ensure_clean, publish};
use super::crypt::{self, Plain, Refused, Rekey, Spot};
use super::var_changes::{VarChanges, var_changes};
use crate::Error;
use crate::agent::AgentKey;
use crate::config::{Klavo, SopsYaml};
use crate::files::{self, FileState, effective_rules};
use crate::git::{Change, FormerMember, Git, Published};
use crate::sops::format::{CompiledRules, Entry, Format, Metadata, Node, PlainDoc, Rules};
use crate::sops::{AgeKeys, SopsFailure};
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
    /// The file's group, or `<owner> (personal)`.
    pub group: String,
    pub gains: Vec<Access>,
    pub loses: Vec<Access>,
    /// Keys in the file that no person or machine has. Kept unless dropped.
    pub unknown: Vec<String>,
    /// Whether the file gets a new data key (without dropping unknown keys).
    pub new_data_key: bool,
    /// The file's encryption rules and its group's, when they differ.
    pub rules_change: Option<RulesChange>,
    /// Whether someone who gains access already reads another file of the
    /// group: the file may have been copied from another group or
    /// repository.
    pub may_be_copied: bool,
}

/// A file's encryption rules changing to its group's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulesChange {
    /// The rules the file's metadata lists.
    pub from: Rules,
    /// The group's rules.
    pub to: Rules,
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
    /// The variables `klavo run` would set that this branch adds or
    /// removes; `None` without a commit to compare with. Information only.
    pub var_changes: Option<VarChanges>,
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

/// The readers and rules for a file Klavo manages: in a group, or in a
/// personal folder. `have`: the file's recipients.
fn target(
    cfg: &SopsYaml,
    roster: &Roster,
    path: &str,
    have: &[String],
) -> Result<Option<Target>, Error> {
    let Some(rule) = cfg.rule_for(path)? else {
        return Ok(None);
    };
    let Some(readers) = roster.klavo.readers(path) else {
        return Ok(None);
    };
    if !crate::files::rule_is_theirs(rule, &readers) {
        return Ok(None);
    }
    let group = readers.label();
    let mut unknown: Vec<String> = Vec::new();
    for key in have {
        if !roster.knows(key) && !unknown.contains(key) {
            unknown.push(key.clone());
        }
    }
    Ok(Some(Target {
        members: roster.klavo.recipients_for(path),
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

const NOT_SOPS: &str = "it isn't a SOPS file Klavo can read; restore it with git";

const NON_AGE: &str = "it is also encrypted for KMS or PGP keys, which Klavo doesn't manage: update its recipients with sops, or move it out of its group's paths";

const UNCHECKED_INI: &str = "it uses INI syntax Klavo can't check (a multi-line value, a quoted key, or a line ending in \\): rewrite that line, or move it out of its group's paths and manage it with sops directly";

/// Why a file that isn't age-only is blocked.
fn non_age(unchecked_syntax: bool) -> String {
    if unchecked_syntax {
        UNCHECKED_INI
    } else {
        NON_AGE
    }
    .to_string()
}

const RULES_UNCHECKABLE: &str = "its encryption rules differ from its group's, and Klavo can't check what new rules would expose in an INI or binary file: re-encrypt it with `sops` by hand, or move it out of the group's paths";

const OTHER_RULE_FIRST: &str = "the first creation rule in .sops.yaml that matches it isn't its group's, so sops would encrypt it with that rule: move that rule below Klavo's rules, or move the file out of the group's paths";

const NOT_AN_AGE_KEY: &str = "it lists a recipient that isn't a valid age key: fix or remove it with `sops`, then run `klavo sync` again";

const NOT_MINE: &str =
    "none of your keys is one of its recipients: ask someone who can read it to run `klavo sync`";

/// The file's text and its sops metadata as they are now, or why they
/// can't be read. Nothing is decrypted.
fn read_meta(ws: &Workspace, path: &str, format: Format) -> Result<(String, Metadata), String> {
    let text = ws
        .read(path)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "it no longer exists".to_string())?;
    let meta = Metadata::read(format, &text).map_err(|_| NOT_SOPS.to_string())?;
    Ok((text, meta))
}

/// Why a file wasn't handed to `sops`, or why `sops` failed on it.
/// `action` is what `sops` was asked to do (`decrypt it`, `re-key it`).
fn refused_reason(path: &str, action: &str, refused: Refused) -> String {
    match refused {
        Refused::NonAge { unchecked_syntax } => non_age(unchecked_syntax),
        Refused::NotSops => again(NOT_SOPS),
        Refused::Sops(SopsFailure::NotARecipient) => NOT_MINE.to_string(),
        Refused::Sops(failure) => crypt::failure_reason(path, action, failure),
    }
}

/// The first value or comment `old` encrypts that `new` would leave in
/// plain text. Walks the tree the way sops does when it encrypts, with the
/// same comments stack, so both rule sets see what encryption would see.
///
/// When `new` are the Kubernetes rules and the file is a Kubernetes Secret,
/// the values of the fields that name and describe it ([`crypt::K8S_PLAIN`]) may
/// become plain text: that is what the Kubernetes rules are for.
fn exposed(tree: &Node, old: &Rules, new: &Rules) -> Option<Spot> {
    let k8s = new.is_kubernetes() && super::values::is_k8s_secret(tree);
    let allowed = |path: &[String]| k8s && crypt::k8s_plain(path);
    find_exposed(
        tree,
        &mut Vec::new(),
        &mut Vec::new(),
        &old.compile(),
        &new.compile(),
        &allowed,
    )
}

fn find_exposed(
    node: &Node,
    path: &mut Vec<String>,
    comments: &mut Vec<Vec<String>>,
    old: &CompiledRules,
    new: &CompiledRules,
    allowed: &dyn Fn(&[String]) -> bool,
) -> Option<Spot> {
    match node {
        Node::Scalar(s) => {
            // Nulls and empty strings are never encrypted.
            let has_value = !s.sops_bytes().is_empty();
            (has_value
                && old.encrypted(path, comments, false)
                && !new.encrypted(path, comments, false)
                && !allowed(path))
            .then(|| Spot::Value(path.clone()))
        }
        Node::Map(entries) | Node::List(entries) => {
            comments.push(Vec::new());
            for i in visit_order(entries) {
                let found = match &entries[i] {
                    Entry::Pair(key, value) => {
                        path.push(key.clone());
                        let found = find_exposed(value, path, comments, old, new, allowed);
                        path.pop();
                        clear_level(comments);
                        found
                    }
                    Entry::Item(value) => {
                        let found = find_exposed(value, path, comments, old, new, allowed);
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
    let fix = match spot {
        Spot::Value(_) => "rename the key or move it to another file",
        Spot::Comment(_) => "remove or move the comment",
    };
    format!(
        "{} is encrypted now, but its group's rules would store it in plain text: {fix}, then run `klavo sync` again",
        crypt::spot_text(spot)
    )
}

fn again(reason: &str) -> String {
    format!("{reason}, then run `klavo sync` again")
}

/// A file in the plan, with what `apply` needs to re-encrypt it.
pub(super) struct Prepared {
    format: Format,
    /// The file's content when it was planned: exactly what is checked and
    /// handed to `sops`.
    text: String,
    /// The group's member keys, in member order.
    members: Vec<String>,
    rules: Rules,
}

impl Prepared {
    /// The file's content when it was planned.
    pub(super) fn text(&self) -> &str {
        &self.text
    }
}

/// Your keys, once a file needs them.
struct Mine {
    /// Your age public keys.
    public: Vec<String>,
    keys: AgeKeys,
}

impl Mine {
    fn of(ids: &[Identity]) -> Mine {
        Mine {
            public: ids.iter().map(|i| i.to_public().to_string()).collect(),
            keys: AgeKeys::from_identities(ids),
        }
    }
}

/// Refuses to encrypt for anyone while a person's entry has no salt, or no
/// valid proof that their SSH key vouches for their age key and salt: a
/// hand edit of `.sops.yaml` can change an age key or a salt, or list
/// someone's SSH key with another's age key, but can't make the proof.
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
pub(super) struct Survey {
    pub(super) plan: SyncPlan,
    /// Per planned file (same order), what re-encrypting it needs.
    pub(super) prepared: Vec<Prepared>,
}

/// What a survey works from: a `.sops.yaml`, and the keys to decrypt with.
pub(super) struct Basis<'k> {
    pub(super) cfg: SopsYaml,
    pub(super) klavo: Klavo,
    /// Who was listed before, besides who git's history lists: a key of
    /// theirs in a file is a loss, never an unknown key.
    pub(super) former: Vec<FormerMember>,
    /// The keys to decrypt with; `None`: yours, asked for only once a file
    /// needs them.
    pub(super) ids: Option<&'k [Identity]>,
    /// Whether to refuse while any person's entry isn't valid.
    pub(super) check_proofs: bool,
    /// Whether the plan names the variables this branch adds or removes.
    pub(super) name_variables: bool,
}

/// The up-to-date files of Klavo's groups that git reports as changed and
/// that an earlier sync re-encrypted but couldn't commit: their committed
/// version needed a sync, and, apart, any other changed one. The caller
/// refuses those unless `no_commit` once it is clear that something will be
/// committed, so that a commit never takes in a change nobody was shown.
pub(super) fn leftovers(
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

/// Who can read a scanned file of a group.
struct Readers {
    group: String,
    path: String,
    keys: Vec<String>,
}

/// Whether `key` already reads a file of `group` other than `path`.
fn reads_elsewhere(readers: &[Readers], group: &str, path: &str, key: &str) -> bool {
    readers
        .iter()
        .any(|r| r.group == group && r.path != path && r.keys.iter().any(|k| k == key))
}

/// The plan and what re-encrypting each planned file needs.
fn survey(ctx: &mut Ctx, no_commit: bool) -> Result<Survey, Error> {
    let (cfg, klavo) = load(ctx)?;
    let basis = Basis {
        cfg,
        klavo,
        former: Vec::new(),
        ids: None,
        check_proofs: true,
        name_variables: true,
    };
    survey_of(ctx, basis, no_commit)
}

/// [`survey`] of `basis`, which needn't be on disk.
pub(super) fn survey_of(ctx: &mut Ctx, basis: Basis, no_commit: bool) -> Result<Survey, Error> {
    let Basis {
        cfg,
        klavo,
        mut former,
        ids,
        check_proofs: checks,
        name_variables,
    } = basis;
    if checks {
        check_proofs(&klavo)?;
    }
    former.extend(Git::new(ctx.ws).former_members()?);
    let scanned = files::scan(ctx.ws, &cfg)?;
    let up_to_date: Vec<String> = scanned
        .iter()
        .filter(|f| f.state == FileState::UpToDate && f.managed())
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
    let readers: Vec<Readers> = scanned
        .iter()
        .filter_map(|f| {
            Some(Readers {
                group: f.label()?,
                path: f.path.clone(),
                keys: f.recipients.clone(),
            })
        })
        .collect();
    let mut out = SyncPlan {
        leftovers,
        var_changes: if name_variables {
            var_changes(ctx.ws, &cfg, &scanned)
        } else {
            None
        },
        ..SyncPlan::default()
    };
    let mut prepared: Vec<(FilePlan, Prepared)> = Vec::new();
    let mut mine: Option<Mine> = None;
    for f in scanned {
        let managed = f.managed();
        let path = f.path;
        let format = f.format;
        match f.state {
            FileState::UpToDate if managed => continue,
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
            FileState::NonAge { unchecked_syntax } if managed => {
                out.blocked.push((path, non_age(unchecked_syntax)));
                continue;
            }
            FileState::NotManaged if managed => {
                out.blocked.push((path, again(OTHER_RULE_FIRST)));
                continue;
            }
            FileState::Refused { reason } => {
                out.blocked.push((path, again(&reason)));
                continue;
            }
            FileState::NeedsSync { .. } | FileState::UnknownRecipients { .. } => {}
            _ => continue,
        }
        let (text, meta) = match read_meta(ctx.ws, &path, format) {
            Ok(read) => read,
            Err(reason) => {
                out.blocked.push((path, again(&reason)));
                continue;
            }
        };
        // `sops` acts on every key the file lists, and may reach the
        // network for one that isn't an age key: it never sees such a file.
        if !meta.age_only() {
            out.blocked
                .push((path, non_age(meta.unchecked_syntax_only())));
            continue;
        }
        let have: Vec<String> = meta.age.iter().map(|s| s.recipient.clone()).collect();
        let Some(t) = target(&cfg, &roster, &path, &have)? else {
            continue;
        };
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
        // sops keeps no rules in a file it stores whole.
        let rules_change =
            (format != Format::Binary && meta.rules != t.rules).then(|| RulesChange {
                from: meta.rules.clone(),
                to: t.rules.clone(),
            });
        if gains.is_empty() && loses.is_empty() && rules_change.is_none() && t.unknown.is_empty() {
            continue;
        }
        // sops would refuse such a key while re-encrypting, after other
        // files were written.
        if t.unknown
            .iter()
            .any(|k| k.parse::<age::x25519::Recipient>().is_err())
        {
            out.blocked.push((path, NOT_AN_AGE_KEY.to_string()));
            continue;
        }
        // Only a parsed document shows what new rules would expose.
        if rules_change.is_some() && !matches!(format, Format::Yaml | Format::Json | Format::Dotenv)
        {
            out.blocked.push((path, RULES_UNCHECKABLE.to_string()));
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
        let mine = match &mut mine {
            Some(mine) => mine,
            none => none.insert(match ids {
                Some(ids) => Mine::of(ids),
                None => Mine::of(&ctx.unlock.identities(
                    &roster.klavo.people,
                    ctx.key,
                    &mut *ctx.prompt,
                )?),
            }),
        };
        if !have.iter().any(|k| mine.public.contains(k)) {
            out.unreadable.push(path);
            continue;
        }
        if rules_change.is_some() {
            let sops = ctx.sops.get()?;
            let plain = match crypt::decrypt(sops, format, &text, &mine.keys) {
                Ok(plain) => plain,
                Err(Refused::Sops(SopsFailure::NotARecipient)) => {
                    out.unreadable.push(path);
                    continue;
                }
                Err(refused) => {
                    let reason = refused_reason(&path, "decrypt it", refused);
                    out.blocked.push((path, reason));
                    continue;
                }
            };
            let doc = std::str::from_utf8(&plain)
                .ok()
                .and_then(|text| PlainDoc::parse(format, text).ok());
            let Some(doc) = doc else {
                out.blocked.push((
                    path,
                    again(&format!(
                        "sops decrypted it to something that isn't valid {}: restore it with git",
                        crypt::format_name(format)
                    )),
                ));
                continue;
            };
            if let Some(spot) = exposed(&doc.tree, &meta.rules, &t.rules) {
                out.blocked.push((path, exposed_reason(&spot)));
                continue;
            }
        }
        let may_be_copied = gains
            .iter()
            .any(|a| reads_elsewhere(&readers, &t.group, &path, &a.key));
        prepared.push((
            FilePlan {
                path,
                group: t.group,
                new_data_key: rules_change.is_some() || !loses.is_empty(),
                gains,
                loses,
                unknown: t.unknown,
                rules_change,
                may_be_copied,
            },
            Prepared {
                format,
                text,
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

/// Works out what `sync` would change. Reads only the files' metadata: a
/// file that changes and that none of your keys is a recipient of is
/// [`SyncPlan::unreadable`] (your keys take one approval, only if a file
/// changes). Only a file whose rules change is decrypted, with `sops`, to
/// check that the new rules wouldn't expose a value. Writes nothing.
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
    let texts = reencrypt(ctx, &now, &prepared, &people, None, drop_unknown)?;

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
        written.push(path.clone());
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

/// The new text of each file of `plan` that is written (with its
/// `prepared` job, in the same order), re-encrypted for its group in
/// memory; nothing is written. Decrypts with `ids`, or, when `None`, with
/// your keys (`people` is who `.sops.yaml` lists).
pub(super) fn reencrypt(
    ctx: &mut Ctx,
    plan: &SyncPlan,
    prepared: &[Prepared],
    people: &[crate::config::Person],
    ids: Option<&[Identity]>,
    drop_unknown: bool,
) -> Result<Vec<(String, String)>, Error> {
    let mut keys: Option<AgeKeys> = None;
    let mut texts: Vec<(String, String)> = Vec::new();
    for (f, job) in plan.files.iter().zip(prepared) {
        let Some(rotate) = writes(f, drop_unknown) else {
            continue;
        };
        let fail = |reason: String| failed(&[], &f.path, reason);
        let sops = ctx.sops.get()?;
        let keys = match &mut keys {
            Some(keys) => keys,
            none => none.insert(match ids {
                Some(ids) => AgeKeys::from_identities(ids),
                None => AgeKeys::from_identities(&ctx.unlock.identities(
                    people,
                    ctx.key,
                    &mut *ctx.prompt,
                )?),
            }),
        };
        let mut recipients = job.members.clone();
        if !drop_unknown {
            recipients.extend(f.unknown.iter().cloned());
        }
        // Decrypting also proves the file intact: `updatekeys` alone would
        // pass a file changed without its key on to its new recipients.
        let plain = crypt::decrypt(sops, job.format, &job.text, keys)
            .map_err(|r| fail(refused_reason(&f.path, "decrypt it", r)))?;
        let new = if rotate {
            let new = crypt::encrypt(
                sops,
                &f.path,
                job.format,
                &plain,
                Plain::Built,
                &recipients,
                &job.rules,
            )
            .map_err(|e| match e {
                Error::CantUse { reason, .. } => fail(reason),
                // What sops encrypted is wrong: a bug, said as such.
                other => other,
            })?;
            // sops, not Klavo's prediction, decides what new rules encrypt.
            if f.rules_change.is_some() {
                crypt::check_still_encrypted(
                    &f.path,
                    job.format,
                    &job.text,
                    &new,
                    job.rules.is_kubernetes(),
                )?;
            }
            new
        } else {
            drop(plain);
            crypt::updatekeys(
                sops,
                &f.path,
                job.format,
                &job.text,
                &recipients,
                &job.rules,
                keys,
            )
            .map_err(|e| match e {
                Rekey::Refused(r) => fail(refused_reason(&f.path, "re-key it", r)),
                Rekey::Output(e) => e,
            })?
        };
        texts.push((f.path.clone(), new));
    }
    Ok(texts)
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

    #[test]
    fn exposed_compiles_each_rule_set_once() {
        let src: String = (0..2000).map(|i| format!("k{i}: v\n")).collect();
        let doc = tree(&src);
        let old = rules(|r| r.encrypted_regex = Some("\\pL{200}".into()));
        let started = std::time::Instant::now();
        assert_eq!(exposed(&doc, &old, &Rules::sops_default()), None);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }
}
