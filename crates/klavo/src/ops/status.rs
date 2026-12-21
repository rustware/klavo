//! `status`: who you are and the state of every secret file. No approval.

use super::Ctx;
use super::var_changes::{VarChanges, var_changes};
use crate::Error;
use crate::config::Klavo;
use crate::files::{self, SecretFile};
use crate::prompt::NoPrompt;
use crate::unlock::Me;

/// What `status` found.
#[derive(Debug, Clone)]
pub struct Status {
    /// `None` when Klavo can't tell who you are without asking, when an
    /// agent fails, in machine mode, or without an Ed25519 key.
    pub me: Option<Me>,
    /// Whether environment keys say who you are: `KLAVO_AGE_KEY`, or
    /// sops's key variables when no agent holds a key of yours.
    pub machine: bool,
    pub klavo: Klavo,
    /// The people whose entry has no salt, or no valid proof that their SSH
    /// key vouches for their age key and salt: `sync` refuses until each runs `klavo
    /// onboard`.
    pub unproven: Vec<String>,
    /// Creation rules in `.sops.yaml` that Klavo doesn't manage.
    pub unmanaged_rules: usize,
    /// Groups whose creation rules in `.sops.yaml` were edited by hand in
    /// their keys or paths, so plain `sops` would encrypt differently.
    pub edited_rules: Vec<String>,
    /// Groups whose generated rules encrypt only `data` and `stringData`
    /// (`klavo group edit <group> --kubernetes`).
    pub kubernetes: Vec<String>,
    pub files: Vec<SecretFile>,
    /// The variables `klavo run` would set that this branch adds or
    /// removes; `None` without a commit to compare with. Information only:
    /// it doesn't count for [`Status::needs_attention`].
    pub var_changes: Option<VarChanges>,
}

impl Status {
    /// Whether any file needs `klavo sync` or a person's attention, or a
    /// person's entry has no salt or no valid proof.
    pub fn needs_attention(&self) -> bool {
        !self.unproven.is_empty() || self.files.iter().any(SecretFile::needs_attention)
    }
}

/// Reads `.sops.yaml` and classifies every secret file. Lists the agents'
/// keys but never asks for a signature, and never asks the person. Only a
/// `--key` that no agent holds stops it.
pub fn status(ctx: &mut Ctx) -> Result<Status, Error> {
    let cfg = ctx.ws.load()?.ok_or(Error::NoSopsYaml)?;
    let klavo = cfg.klavo().cloned().ok_or(Error::NoKlavoSection)?;
    let me = match ctx.unlock.me(&klavo.people, ctx.key, &mut NoPrompt) {
        Ok(me) => me,
        // A key named with --key that no agent holds is the person's mistake.
        Err(e @ Error::KeyNotFound { .. }) if ctx.key.is_some() => return Err(e),
        // Picking among several keys would mean asking; an agent that
        // fails doesn't stop the files from being reported.
        Err(_) => None,
    };
    let unmanaged_rules = cfg.rules().iter().filter(|r| r.group.is_none()).count();
    let files = files::scan(ctx.ws, &cfg)?;
    let var_changes = var_changes(ctx.ws, &cfg, &files);
    // Without a key of yours in an agent, sops's key variables say who you are.
    let machine = ctx.unlock.machine() || (me.is_none() && ctx.unlock.sops_env());
    Ok(Status {
        me,
        machine,
        unproven: klavo.unproven(),
        unmanaged_rules,
        edited_rules: cfg.hand_edited_groups(),
        kubernetes: klavo
            .groups
            .iter()
            .filter(|g| cfg.group_rules(&g.name).is_some_and(|r| r.is_kubernetes()))
            .map(|g| g.name.clone())
            .collect(),
        klavo,
        files,
        var_changes,
    })
}
