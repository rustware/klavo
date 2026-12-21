//! The text the `klavo` command prints for each result. Every piece of
//! repository, agent or git text goes through `term::clean` (or
//! `clean_line` inside a list line), so it can't rewrite the screen or
//! forge a line.

use std::fmt::Write;

use crate::agent::AgentKind;
use crate::config::Klavo;
use crate::files::{FileState, SecretFile};
use crate::git::Published;
use crate::ops::{
    Access, Changed, FilePlan, KeyList, MemberKind, NewFile, Onboarded, Onboarding, Removed,
    Status, SyncPlan, VarChanges,
};
use crate::sops::format::Rules;
use crate::term::{clean, clean_line};

/// What to call an agent by where it was found.
pub fn agent_kind(kind: AgentKind) -> &'static str {
    match kind {
        AgentKind::EnvSocket => "SSH_AUTH_SOCK",
        AgentKind::OnePassword => "1Password",
        AgentKind::Bitwarden => "Bitwarden",
        AgentKind::WindowsPipe => "Windows OpenSSH agent",
    }
}

/// An error as Klavo prints it. Errors are one line; text from git can
/// span several, and those lines are indented so none can pass for a line
/// of Klavo's own.
pub fn error(e: &crate::Error) -> String {
    format!("error: {}", clean(&e.to_string()).replace('\n', "\n  "))
}

/// A summary from an operation as a sentence: capital letter, full stop.
pub fn sentence(summary: &str) -> String {
    let s = clean_line(summary);
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}.", first.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

/// What happened to a commit. The flag is true when the push failed, which
/// makes the command exit 1; that text belongs on stderr.
pub fn published(p: &Published) -> (String, bool) {
    if p.no_repo {
        return (
            "This folder isn't in a git repository, so nothing was committed: share the changed files with your team.\n".into(),
            false,
        );
    }
    let Some(branch) = &p.branch else {
        return (
            "Changed `.sops.yaml`. Nothing was committed.\n".into(),
            false,
        );
    };
    let b = clean_line(branch);
    if let Some(err) = &p.push_error {
        let mut out = format!("Committed on `{b}`, but pushing it failed:\n");
        for line in clean(err).lines() {
            let _ = writeln!(out, "  {line}");
        }
        let _ = writeln!(
            out,
            "The commit is still there. Push it with `git push -u origin {b}`, then open a pull request."
        );
        return (out, true);
    }
    let text = if !p.pushed {
        format!(
            "Committed on `{b}`. This repository has no `origin` remote: push it and open a pull request.\n"
        )
    } else if let Some(link) = &p.link {
        format!(
            "Committed on `{b}`. Open a pull request: {}\n",
            clean_line(link)
        )
    } else {
        format!("Committed on `{b}` and pushed it. Open a pull request for it.\n")
    };
    (text, false)
}

/// A change to `.sops.yaml`. When `onboard` replaced someone's keys (another
/// SSH key), that comes first, on its own: a default name can be a
/// teammate's.
pub fn changed(c: &Changed) -> (String, bool) {
    changed_with(c, "")
}

/// [`changed`], with `more` between what changed and how it was committed.
fn changed_with(c: &Changed, more: &str) -> (String, bool) {
    let mut out = String::new();
    if let Some(rest) = c.summary.strip_prefix("replaced ") {
        let name = clean_line(rest.split("'s keys").next().unwrap_or(rest));
        let _ = if c.published.no_repo {
            writeln!(
                out,
                "Warning: replaced {name}'s keys. If you aren't {name}, don't share this change: put back the files it changed from your copy of them, then run `klavo onboard --name <your name>`.\n"
            )
        } else {
            writeln!(
                out,
                "Warning: replaced {name}'s keys. If you aren't {name}, don't merge this: close the pull request and run `klavo onboard --name <your name>`.\n"
            )
        };
    }
    let _ = writeln!(out, "{}", sentence(&c.summary));
    out.push_str(more);
    let (text, failed) = published(&c.published);
    out.push_str(&text);
    (out, failed)
}

/// `onboard`: what changed, the files re-encrypted for your new age key,
/// and who re-encrypts the ones you couldn't.
pub fn onboarded(o: &Onboarded) -> (String, bool) {
    let more = if o.reencrypted.is_empty() {
        String::new()
    } else {
        format!(
            "Re-encrypted {} for the new age key.\n",
            files(o.reencrypted.len())
        )
    };
    let (mut out, failed) = changed_with(&o.changed, &more);
    if !o.teammates.is_empty() {
        let _ = writeln!(
            out,
            "Ask a teammate in {} to run `klavo sync`{}: it re-encrypts the files for your new age key.",
            and_list(&o.teammates),
            if o.changed.published.no_repo {
                " once they have the new `.sops.yaml`"
            } else {
                " on this branch"
            }
        );
    }
    (out, failed)
}

/// Before `onboard` lists a new age key without the one listed now: the
/// groups where you are the only person keep files nobody can re-encrypt.
pub fn onboard_alone(alone: &[String]) -> String {
    format!(
        "Klavo can't derive the age key your entry lists now (its salt is missing, or doesn't give that key), so it can't re-encrypt your files for the new one. You're the only person in {}: nobody else can re-encrypt their files, so they stay readable only with the age key your entry lists now, which Klavo can't derive. If you have an earlier copy of your entry's `salt:` line, put it back and run `klavo onboard` again instead.\n",
        and_list(alone)
    )
}

/// What `onboard` asks before re-encrypting your files for your new age
/// key, naming everyone else the re-encryption gives access to.
pub fn onboard_question(o: &Onboarding) -> String {
    let Some(plan) = o.reencrypts() else {
        return "List your new age key?".into();
    };
    let n = files_to_write(plan, false);
    if n == 0 {
        return "List your new age key anyway?".into();
    }
    let mut others: Vec<String> = Vec::new();
    for a in plan.files.iter().flat_map(|f| &f.gains) {
        if a.who != o.name() && !others.contains(&a.who) {
            others.push(a.who.clone());
        }
    }
    if others.is_empty() {
        format!("List your new age key and re-encrypt {} for it?", files(n))
    } else {
        format!(
            "List your new age key and re-encrypt {} for it and for {}?",
            files(n),
            and_list(&others)
        )
    }
}

/// Before `onboard` lists a new age key: files outside Klavo's groups that
/// list the age key your entry lists now, which it doesn't re-encrypt.
pub fn onboard_outside(paths: &[String]) -> String {
    let mut out = "These files outside Klavo's groups are encrypted for the age key your entry lists now, and onboard doesn't re-encrypt them; once your entry lists the new key, Klavo can't derive that one any more. To keep them readable, move them under one of your groups' paths first, so onboard re-encrypts them too:\n".to_string();
    for p in paths {
        let _ = writeln!(out, "  {}", clean_line(p));
    }
    out
}

/// `a`, `a and b`, `a, b and c`, cleaned for the terminal.
fn and_list(list: &[String]) -> String {
    let list: Vec<String> = list.iter().map(|n| clean_line(n).into_owned()).collect();
    match list.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Who can read a file that was just created.
pub fn new_file_readers(f: &NewFile) -> String {
    match &f.group {
        Some(g) => format!("the members of {}: {}", clean_line(g), and_list(&f.members)),
        None => format!("{} alone (a personal folder)", and_list(&f.members)),
    }
}

/// The suggestion to encrypt only `data` and `stringData` after saving a
/// Kubernetes Secret in `group`, whose rules encrypt it whole; nothing
/// without a group.
pub fn kubernetes_hint(group: Option<&str>) -> String {
    let Some(group) = group else {
        return String::new();
    };
    let g = clean_line(group);
    format!(
        "This is a Kubernetes Secret, and {g} encrypts every value in it, `apiVersion`, `kind` and `metadata` too, which Flux and KSOPS can't read. To encrypt only `data` and `stringData`, run `klavo group edit {g} --kubernetes`, then `klavo sync`.\n"
    )
}

/// The line that names the keys a save left in plain text; nothing when
/// there are none.
pub fn plain_keys_line(keys: &[String]) -> String {
    if keys.is_empty() {
        return String::new();
    }
    let names: Vec<String> = keys
        .iter()
        .map(|k| format!("`{}`", clean_line(k)))
        .collect();
    format!(
        "Stored in plain text by the group's rules: {}.\n",
        names.join(", ")
    )
}

/// `remove`: what changed, and what the person could read.
pub fn removed(r: &Removed) -> (String, bool) {
    let (mut out, failed) = changed(&r.changed);
    if r.could_read.is_empty() {
        out.push_str("They couldn't read any secret file.\n");
    } else {
        out.push_str(
            "They could read these files, and may have kept what they saw. Decide with your team which secrets to rotate:\n",
        );
        for f in &r.could_read {
            let _ = writeln!(out, "  {}", clean_line(f));
        }
        if r.changed.published.no_repo {
            // Without the history of `.sops.yaml`, their key is one `sync`
            // doesn't know, and keeps unless told otherwise.
            out.push_str(
                "Run `klavo sync --drop-unknown` to re-encrypt them with new data keys and without their key: outside a git repository, `sync` can't tell it from a key it doesn't know.\n",
            );
        } else {
            out.push_str("Run `klavo sync` to re-encrypt them with new data keys.\n");
        }
    }
    (out, failed)
}

/// What `machine add` prints around a generated private key. The key is
/// written as it is, never copied into a `String` of its own.
pub fn write_machine_key(
    out: &mut dyn std::io::Write,
    name: &str,
    key: &zeroize::Zeroizing<String>,
) -> std::io::Result<()> {
    write!(
        out,
        "Machine {} added. Its private key, shown only this once:\n\n",
        clean_line(name)
    )?;
    out.write_all(key.as_bytes())?;
    out.write_all(
        b"\n\nStore it as a secret in your CI (for example a GitHub Actions secret) and expose it to Klavo as KLAVO_AGE_KEY.\n",
    )?;
    out.flush()
}

/// The state words `status` uses.
pub fn state_word(f: &SecretFile) -> &'static str {
    match f.state {
        FileState::UpToDate => "up to date",
        FileState::NeedsSync { .. } => "needs sync",
        FileState::UnknownRecipients { .. } => "has recipients Klavo doesn't know",
        FileState::Plaintext => "not encrypted",
        FileState::Unreadable { .. } => "can't be read",
        FileState::NonAge {
            unchecked_syntax: false,
        } => "uses keys other than age (not managed by Klavo)",
        FileState::NonAge {
            unchecked_syntax: true,
        } => "uses INI syntax Klavo can't check (not managed by Klavo)",
        FileState::NotManaged => "not managed by Klavo",
        FileState::NoGroup => "no group",
        FileState::Refused { .. } => "linked or duplicated",
    }
}

/// The order of the states in `status`: what needs attention first.
const STATE_ORDER: [&str; 10] = [
    "needs sync",
    "has recipients Klavo doesn't know",
    "not encrypted",
    "can't be read",
    "linked or duplicated",
    "uses keys other than age (not managed by Klavo)",
    "uses INI syntax Klavo can't check (not managed by Klavo)",
    "up to date",
    "not managed by Klavo",
    "no group",
];

fn file_line(f: &SecretFile) -> String {
    let mut line = format!("    {}", clean_line(&f.path));
    match (&f.group, &f.owner) {
        (Some(g), _) => {
            let _ = write!(line, "  ({})", clean_line(g));
        }
        (None, Some(o)) => {
            let _ = write!(line, "  ({}'s personal folder)", clean_line(o));
        }
        _ => {}
    }
    match &f.state {
        FileState::NeedsSync { rules_differ: true } => {
            line.push_str(": its encryption rules differ from its group's");
        }
        FileState::UnknownRecipients { keys } => {
            let keys: Vec<String> = keys.iter().map(|k| clean_line(k).into_owned()).collect();
            let _ = write!(line, ": {}", keys.join(", "));
        }
        FileState::NotManaged if f.group.is_some() => {
            line.push_str(
                ": the first creation rule that matches it in .sops.yaml isn't its group's",
            );
        }
        FileState::Unreadable { reason } | FileState::Refused { reason } => {
            let _ = write!(line, ": {}", clean_line(reason));
        }
        _ => {}
    }
    line
}

fn names<'a>(list: impl Iterator<Item = &'a String>) -> String {
    let all: Vec<String> = list.map(|n| clean_line(n).into_owned()).collect();
    if all.is_empty() {
        "none".into()
    } else {
        all.join(", ")
    }
}

/// `status`. `you` is the text after "You:".
pub fn status(s: &Status, you: &str) -> String {
    let k = &s.klavo;
    let mut out = format!("You: {}\n\n", clean(you));
    let _ = writeln!(out, "People: {}", names(k.people.iter().map(|p| &p.name)));
    if !s.unproven.is_empty() {
        let _ = writeln!(
            out,
            "  needs attention: {}: no salt, or no valid proof that the SSH key vouches for the age key and salt",
            names(s.unproven.iter())
        );
    }
    let _ = writeln!(
        out,
        "Machines: {}",
        names(k.machines.iter().map(|m| &m.name))
    );
    if k.groups.is_empty() {
        out.push_str("Groups: none\n");
    } else {
        out.push_str("Groups:\n");
        for g in &k.groups {
            let paths: Vec<String> = g.paths.iter().map(|p| clean_line(p).into_owned()).collect();
            let _ = writeln!(out, "  {}: {}", clean_line(&g.name), paths.join(", "));
            let _ = writeln!(out, "    members: {}", names(g.members.iter()));
            if s.kubernetes.contains(&g.name) {
                out.push_str("    Kubernetes: only `data` and `stringData` are encrypted\n");
            }
        }
    }
    if !k.personal.is_empty() {
        let paths: Vec<String> = k
            .personal
            .iter()
            .map(|p| clean_line(p).into_owned())
            .collect();
        let _ = writeln!(
            out,
            "Personal folders: {} (each person and machine reads only their own)",
            paths.join(", ")
        );
    }
    if s.files.is_empty() {
        out.push_str("Files: none yet; create one with `klavo edit <file>`\n");
    } else {
        out.push_str("Files:\n");
        for word in STATE_ORDER {
            let files: Vec<&SecretFile> =
                s.files.iter().filter(|f| state_word(f) == word).collect();
            if files.is_empty() {
                continue;
            }
            let _ = writeln!(out, "  {word}");
            for f in files {
                let _ = writeln!(out, "{}", file_line(f));
            }
        }
    }
    if let Some(v) = &s.var_changes {
        out.push_str(&var_changes(v));
    }
    if s.unmanaged_rules > 0 {
        let _ = writeln!(
            out,
            "{} creation rule{} in .sops.yaml {} managed by Klavo.",
            s.unmanaged_rules,
            if s.unmanaged_rules == 1 { "" } else { "s" },
            if s.unmanaged_rules == 1 {
                "isn't"
            } else {
                "aren't"
            },
        );
    }
    if !s.edited_rules.is_empty() {
        let _ = writeln!(
            out,
            "Klavo's creation rules for {} in .sops.yaml were edited by hand: they don't list their group's keys and paths, so plain `sops` would encrypt new files differently. Check who changed them; Klavo writes them again with its next change to .sops.yaml.",
            and_list(&s.edited_rules)
        );
    }
    if s.files.iter().any(|f| {
        matches!(
            f.state,
            FileState::NeedsSync { .. } | FileState::UnknownRecipients { .. }
        )
    }) {
        out.push_str("Run `klavo sync` to re-encrypt the files that need it.\n");
    }
    if !s.unproven.is_empty() {
        let _ = writeln!(
            out,
            "Ask {} to run `klavo onboard` on this branch, which lists a new age key for them; until then `klavo sync` refuses.",
            names(s.unproven.iter())
        );
    }
    out
}

/// Who a key in the plan is, as the heading of a block.
fn who(a: &Access, klavo: &Klavo, loses: bool) -> String {
    let name = clean_line(&a.who);
    let key = clean_line(&a.key);
    let current = klavo.people.iter().any(|p| p.age == a.key)
        || klavo.machines.iter().any(|m| m.age == a.key);
    let listed = klavo.people.iter().any(|p| p.name == a.who)
        || klavo.machines.iter().any(|m| m.name == a.who);
    match &a.kind {
        // Still listed, with another key: their key was replaced (`onboard`).
        _ if loses && !current && listed && a.kind != MemberKind::Unknown => {
            format!("{name}'s previous key ({key})")
        }
        _ if loses && !current && a.kind != MemberKind::Unknown => {
            format!("{name} (former member {key})")
        }
        // Gaining access shows the age key too: it is what the files are
        // encrypted for, and the person can compare it with `klavo key show`.
        MemberKind::Person { fingerprint } if !loses => {
            format!(
                "{name} (ssh-ed25519 {} \u{2192} {key})",
                clean_line(fingerprint)
            )
        }
        MemberKind::Person { fingerprint } => {
            format!("{name} (ssh-ed25519 {})", clean_line(fingerprint))
        }
        MemberKind::Machine => format!("{name} (machine {key})"),
        MemberKind::Unknown => format!("{key} (a key Klavo doesn't know)"),
    }
}

/// Lines `  group  path`, the group shown once per run of its files.
fn file_rows(rows: &[(&str, &str)]) -> String {
    let mut out = String::new();
    let mut last: Option<&str> = None;
    for (group, path) in rows {
        let g = clean_line(group);
        if last == Some(*group) {
            let _ = writeln!(
                out,
                "  {}  {}",
                " ".repeat(g.chars().count()),
                clean_line(path)
            );
        } else {
            let _ = writeln!(out, "  {g}  {}", clean_line(path));
        }
        last = Some(*group);
    }
    out
}

/// One block per heading, in the order headings first appear.
fn blocks<'a>(items: impl Iterator<Item = (String, &'a FilePlan)>) -> Vec<String> {
    let mut order: Vec<(String, Vec<(&str, &str)>)> = Vec::new();
    for (heading, f) in items {
        let row = (f.group.as_str(), f.path.as_str());
        match order.iter_mut().find(|(h, _)| *h == heading) {
            Some((_, rows)) => rows.push(row),
            None => order.push((heading, vec![row])),
        }
    }
    order
        .into_iter()
        .map(|(heading, rows)| format!("{heading}\n{}", file_rows(&rows)))
        .collect()
}

const MAY_BE_COPIED: &str = "These files may have been copied from another group or repository: people who can already read the rest of their group gain access to them. Check where they came from.";

/// What `sync` would do, as in `docs/team.md`: one block per person or
/// machine, then keys Klavo doesn't know, rules changes, files that may
/// have been copied, the variables that changed, then the files it can't
/// touch.
pub fn sync_plan(plan: &SyncPlan, klavo: &Klavo) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.extend(blocks(plan.files.iter().flat_map(|f| {
        f.gains
            .iter()
            .map(move |a| (format!("{} gains access", who(a, klavo, false)), f))
    })));
    parts.extend(blocks(plan.files.iter().flat_map(|f| {
        f.loses
            .iter()
            .map(move |a| (format!("{} loses access", who(a, klavo, true)), f))
    })));
    parts.extend(blocks(plan.files.iter().flat_map(|f| {
        f.unknown.iter().map(move |k| {
            (
                format!("{} (a key Klavo doesn't know) can read", clean_line(k)),
                f,
            )
        })
    })));
    parts.extend(blocks(plan.files.iter().filter_map(|f| {
        let c = f.rules_change.as_ref()?;
        Some((
            format!(
                "Encryption rules change from `{}` to `{}`",
                rules_text(&c.from),
                rules_text(&c.to)
            ),
            f,
        ))
    })));
    parts.extend(blocks(
        plan.files
            .iter()
            .filter(|f| f.may_be_copied)
            .map(|f| (MAY_BE_COPIED.to_string(), f)),
    ));
    if let Some(v) = &plan.var_changes {
        let text = var_changes(v);
        if !text.is_empty() {
            parts.push(text);
        }
    }
    if !plan.unreadable.is_empty() {
        let mut text = "Can't re-encrypt these files: you're not a recipient\n".to_string();
        for p in &plan.unreadable {
            let _ = writeln!(text, "  {}", clean_line(p));
        }
        parts.push(text);
    }
    if !plan.blocked.is_empty() {
        let mut text = "Won't re-encrypt these files:\n".to_string();
        for (p, reason) in &plan.blocked {
            let _ = writeln!(text, "  {}: {}", clean_line(p), clean_line(reason));
        }
        parts.push(text);
    }
    parts.join("\n")
}

/// The variables `klavo run` would set that changed, one line per group;
/// empty when none did. For `status` and the sync plan.
pub fn var_changes(v: &VarChanges) -> String {
    if v.groups.is_empty() {
        return String::new();
    }
    let ticked = |names: &[String]| {
        names
            .iter()
            .map(|n| format!("`{}`", clean_line(n)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = format!(
        "Variables `klavo run` would set that changed since {}:\n",
        clean_line(&v.since)
    );
    for g in &v.groups {
        let mut parts = Vec::new();
        if !g.added.is_empty() {
            parts.push(format!("added {}", ticked(&g.added)));
        }
        if !g.removed.is_empty() {
            parts.push(format!("removed {}", ticked(&g.removed)));
        }
        let _ = writeln!(out, "  {}: {}", clean_line(&g.group), parts.join("; "));
    }
    out
}

/// Encryption rules as `.sops.yaml` sets them: `encrypted_regex: ^data$`,
/// each selector that is set in turn, or `none`.
pub fn rules_text(r: &Rules) -> String {
    let selectors = [
        ("unencrypted_suffix", &r.unencrypted_suffix),
        ("encrypted_suffix", &r.encrypted_suffix),
        ("unencrypted_regex", &r.unencrypted_regex),
        ("encrypted_regex", &r.encrypted_regex),
        ("unencrypted_comment_regex", &r.unencrypted_comment_regex),
        ("encrypted_comment_regex", &r.encrypted_comment_regex),
    ];
    let mut parts: Vec<String> = selectors
        .into_iter()
        .filter_map(|(name, value)| Some(format!("{name}: {}", clean_line(value.as_deref()?))))
        .collect();
    if r.mac_only_encrypted {
        parts.push("mac_only_encrypted: true".to_string());
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(", ")
    }
}

/// The files an earlier sync re-encrypted but didn't commit, which this
/// sync's commit takes in.
pub fn leftovers(paths: &[String], also: bool) -> String {
    let mut out = format!(
        "{} {} an earlier sync re-encrypted but didn't commit:\n",
        if also {
            "Also committing"
        } else {
            "Committing"
        },
        files(paths.len())
    );
    for p in paths {
        let _ = writeln!(out, "  {}", clean_line(p));
    }
    out
}

/// How many files `sync` writes, given whether unknown keys are dropped.
pub fn files_to_write(plan: &SyncPlan, drop_unknown: bool) -> usize {
    plan.files
        .iter()
        .filter(|f| f.is_written(drop_unknown))
        .count()
}

/// "1 file", "2 files".
pub fn files(n: usize) -> String {
    format!("{n} file{}", if n == 1 { "" } else { "s" })
}

/// `key list`.
pub fn key_list(list: &KeyList, machine: bool) -> String {
    let mut out = String::new();
    if machine {
        out.push_str("Klavo uses the age key in KLAVO_AGE_KEY here, and asks no SSH agent.\n");
        return out;
    }
    if list.agents.is_empty() && list.unreachable.is_empty() {
        out.push_str("No SSH agent found: open your password manager and enable its SSH agent.\n");
    }
    for a in &list.agents {
        let _ = writeln!(out, "{} at {}", agent_kind(a.kind), clean_line(&a.location));
        if a.keys.is_empty() {
            out.push_str("  no keys\n");
        }
        for (found, owner) in &a.keys {
            let whose = match owner {
                Some(name) => clean_line(name).into_owned(),
                None if found.key.is_ed25519() => "not in .sops.yaml".into(),
                None => "not Ed25519: can't hold an age key".into(),
            };
            let _ = writeln!(
                out,
                "  {} {}  ({whose})",
                clean_line(&found.key.fingerprint()),
                clean_line(&found.key.comment)
            );
        }
    }
    for u in &list.unreachable {
        let _ = writeln!(
            out,
            "{} at {} can't be reached: {}",
            agent_kind(u.kind),
            clean_line(&u.location),
            clean_line(&u.reason)
        );
    }
    out
}
