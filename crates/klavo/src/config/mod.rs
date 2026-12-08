//! `.sops.yaml`: Klavo's `klavo:` section (people, machines, groups) and the
//! creation rules sops reads.

mod glob;
mod model;

pub use glob::{glob_to_regex, path_matches, sample_path};
pub use model::{Group, Klavo, Machine, Overlap, Person};
