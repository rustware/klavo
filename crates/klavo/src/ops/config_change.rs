//! The one path every `.sops.yaml`-changing command goes through.

use super::Ctx;
use crate::Error;
use crate::config::Klavo;
use crate::git::{Change, Git, Published};

/// What a change is called in git.
#[derive(Debug, Clone)]
pub struct ChangeMeta {
    /// Names the branch: `klavo/<action>-<name>`.
    pub action: String,
    pub name: String,
    /// The commit message.
    pub message: String,
    pub no_commit: bool,
}

/// What a change did.
#[derive(Debug, Clone)]
pub struct Changed {
    pub summary: String,
    pub published: Published,
}

pub(crate) const SOPS_YAML: &str = ".sops.yaml";

/// Refuses to go on when `paths` have uncommitted changes (unless nothing
/// will be committed).
pub(crate) fn ensure_clean(ctx: &Ctx, paths: &[String], no_commit: bool) -> Result<(), Error> {
    if no_commit {
        return Ok(());
    }
    let dirty = Git::new(ctx.ws).dirty(paths)?;
    if dirty.is_empty() {
        Ok(())
    } else {
        Err(Error::Dirty {
            files: dirty
                .iter()
                .map(|f| crate::term::clean_line(f).into_owned())
                .collect(),
        })
    }
}

/// Writes `files` (relative to the config dir) and commits them.
pub(crate) fn write_and_publish(
    ctx: &Ctx,
    meta: ChangeMeta,
    files: Vec<(String, String)>,
    summary: String,
) -> Result<Changed, Error> {
    let paths: Vec<String> = files.iter().map(|(p, _)| p.clone()).collect();
    ensure_clean(ctx, &paths, meta.no_commit)?;
    for (path, text) in &files {
        ctx.ws.write(path, text)?;
    }
    let published = Git::new(ctx.ws).publish(&Change {
        action: meta.action,
        name: meta.name,
        message: meta.message,
        paths,
        on_current_branch: false,
        no_commit: meta.no_commit,
    })?;
    Ok(Changed { summary, published })
}

/// The `klavo:` section of the current `.sops.yaml`.
pub(crate) fn current_klavo(ctx: &Ctx) -> Result<Klavo, Error> {
    ctx.ws
        .load()?
        .ok_or(Error::NoSopsYaml)?
        .klavo()
        .cloned()
        .ok_or(Error::NoKlavoSection)
}

/// Loads `.sops.yaml` (it must have a `klavo:` section), applies `f` to a
/// copy of the section, writes the result with `with_klavo`, and commits it
/// on a new branch. `f` returns the summary of what it did.
pub fn change_config(
    ctx: &mut Ctx,
    meta: ChangeMeta,
    f: impl FnOnce(&mut Klavo) -> Result<String, Error>,
) -> Result<Changed, Error> {
    let sops = ctx.ws.load()?.ok_or(Error::NoSopsYaml)?;
    let mut klavo = sops.klavo().cloned().ok_or(Error::NoKlavoSection)?;
    ensure_clean(ctx, &[SOPS_YAML.to_string()], meta.no_commit)?;
    let summary = f(&mut klavo)?;
    let text = sops.with_klavo(&klavo)?;
    write_and_publish(ctx, meta, vec![(SOPS_YAML.to_string(), text)], summary)
}
