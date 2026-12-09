//! `.sops.yaml`: Klavo's `klavo:` section (people, machines, groups) and the
//! creation rules sops reads.

mod glob;
mod model;
mod render;
mod sops_yaml;
mod splice;

pub use glob::{glob_to_regex, globs_overlap, path_matches};
pub use model::{Group, Klavo, Machine, Overlap, Person};
pub(crate) use model::{check_age, check_ssh, valid_name};
pub use sops_yaml::{CreationRule, SopsYaml, generated_rules};
