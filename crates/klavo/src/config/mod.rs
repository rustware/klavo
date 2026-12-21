//! `.sops.yaml`: Klavo's `klavo:` section (people, machines, groups) and the
//! creation rules sops reads.

mod glob;
mod model;
mod render;
mod sops_yaml;
mod splice;

pub use glob::{
    NAME, any_member, check_pattern, for_member, glob_to_regex, globs_overlap, is_personal,
    path_matches,
};
pub use model::{Group, Klavo, LATEST_VERSION, Machine, Overlap, Person, Readers};
pub(crate) use model::{check_age, check_ssh, valid_name};
pub use sops_yaml::{CreationRule, GroupRules, SopsYaml, generated_rules};
