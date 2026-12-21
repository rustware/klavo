//! The variables `klavo run` would set that a branch adds or removes, per
//! group, for `status` and `sync` to show. Information only: names are read
//! from the encrypted files, nothing is decrypted, and without git there is
//! nothing to compare with.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::run::variable_names;
use crate::Error;
use crate::config::SopsYaml;
use crate::files::{self, FileState, SecretFile};
use crate::git::Git;
use crate::sops::format::{Format, SopsFile};
use crate::workspace::Workspace;

/// The variables of one group that changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarChange {
    pub group: String,
    /// Sorted, once each.
    pub added: Vec<String>,
    /// Sorted, once each.
    pub removed: Vec<String>,
}

/// What changed, and since when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarChanges {
    /// What the names are compared with, as shown: the default branch in
    /// backticks, or `the last commit`.
    pub since: String,
    /// Only groups with a change, sorted by name.
    pub groups: Vec<VarChange>,
}

const LAST_COMMIT: &str = "the last commit";

type Names = BTreeMap<String, BTreeSet<String>>;

/// The variables `run` would set from the group files `scanned` found,
/// compared with those at the commit where this branch left the default
/// branch, or, on it, at HEAD. Both sides are read with the current
/// `.sops.yaml`. `None` when there is no commit to compare with or git
/// fails: the comparison never stops a command.
pub fn var_changes(ws: &Workspace, cfg: &SopsYaml, scanned: &[SecretFile]) -> Option<VarChanges> {
    let git = Git::new(ws);
    let base = git.base().ok()??;
    let before = names_at(&git, cfg, &base.commit).ok()?;
    let now = names_now(ws, scanned);
    let groups: BTreeSet<&String> = before.keys().chain(now.keys()).collect();
    let empty = BTreeSet::new();
    let groups = groups
        .into_iter()
        .filter_map(|group| {
            let was = before.get(group).unwrap_or(&empty);
            let is = now.get(group).unwrap_or(&empty);
            let change = VarChange {
                group: group.clone(),
                added: is.difference(was).cloned().collect(),
                removed: was.difference(is).cloned().collect(),
            };
            (!change.added.is_empty() || !change.removed.is_empty()).then_some(change)
        })
        .collect();
    let since = match base.branch {
        Some(branch) => format!("`{branch}`"),
        None => LAST_COMMIT.to_string(),
    };
    Some(VarChanges { since, groups })
}

/// Whether `run` reads a file in this state.
fn read_by_run(state: &FileState) -> bool {
    matches!(
        state,
        FileState::UpToDate | FileState::NeedsSync { .. } | FileState::UnknownRecipients { .. }
    )
}

/// The names in `text`, a file of `format`; `None` when `run` can't turn
/// that format into variables or the text isn't a sops file.
fn names_in(format: Format, text: &str) -> Option<Vec<String>> {
    if !matches!(format, Format::Yaml | Format::Json | Format::Dotenv) {
        return None;
    }
    let file = SopsFile::parse(format, text).ok()?;
    Some(variable_names(&file.tree, format))
}

/// The names in the working tree's group files. Links and duplicates
/// (refused) and files `run` wouldn't read are left out.
fn names_now(ws: &Workspace, scanned: &[SecretFile]) -> Names {
    let mut out = Names::new();
    for f in scanned {
        let Some(group) = f.label() else { continue };
        if !read_by_run(&f.state) {
            continue;
        }
        let Ok(Some(text)) = ws.read(&f.path) else {
            continue;
        };
        if let Some(names) = names_in(f.format, &text) {
            out.entry(group.clone()).or_default().extend(names);
        }
    }
    out
}

/// The names in the group files of `commit`, judged as the scan judges the
/// files on disk. Links are never listed, so never read.
fn names_at(git: &Git, cfg: &SopsYaml, commit: &str) -> Result<Names, Error> {
    let klavo = cfg.klavo().ok_or(Error::NoKlavoSection)?;
    let mut out = Names::new();
    for f in git.files_at(commit)? {
        let Some(group) = klavo.readers(&f.path).map(|r| r.label()) else {
            continue;
        };
        let format = Format::from_path(Path::new(&f.path));
        if !matches!(format, Format::Yaml | Format::Json | Format::Dotenv) {
            continue;
        }
        let Some(text) = git.blob_text(&f.blob)? else {
            continue;
        };
        // Keys of former members only change which state needs a sync. A
        // file that can't be judged is left out, not the whole comparison.
        let Ok(Some(state)) = files::state_of_text(cfg, &[], &f.path, &text) else {
            continue;
        };
        if !read_by_run(&state) {
            continue;
        }
        if let Some(names) = names_in(format, &text) {
            out.entry(group).or_default().extend(names);
        }
    }
    Ok(out)
}
