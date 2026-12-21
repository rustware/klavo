//! What Klavo does, as library functions. They take a [`Ctx`], return
//! plain result structs and never print.

mod config_change;
mod crypt;
mod join;
mod manage;
mod onboard;
pub mod run;
mod status;
mod sync;
mod values;
mod var_changes;

pub use config_change::{ChangeMeta, Changed, change_config};
pub use join::{
    AgentKeys, KeyList, WhoAmI, add, init, key_check, key_list, key_show, parse_whoami, whoami,
};
pub use manage::{
    MachineAdded, Removed, grant, group_add, group_edit, group_remove, machine_add, personal,
    remove, revoke,
};
pub use onboard::{Onboarded, Onboarding, onboard, onboard_apply, onboard_plan};
pub use status::{Status, status};
pub use sync::{Access, FilePlan, MemberKind, RulesChange, SyncPlan, Synced, apply, plan};
pub use values::{Editing, NewFile, SaveOutcome, SetOutcome, open, save, set};
pub use var_changes::{VarChange, VarChanges, var_changes};

use crate::prompt::Prompt;
use crate::sops::LazySops;
use crate::unlock::Unlock;
use crate::workspace::Workspace;

/// Everything an operation needs from its surroundings.
pub struct Ctx<'a, 's> {
    pub ws: &'a Workspace,
    pub unlock: &'a mut Unlock,
    pub prompt: &'a mut dyn Prompt,
    /// The fingerprint of the SSH key to use (`--key`), if one was named.
    pub key: Option<&'a str>,
    pub now: time::OffsetDateTime,
    /// The `sops` binary, found (or installed) only when an operation
    /// first needs it.
    pub sops: &'a mut LazySops<'s>,
}
