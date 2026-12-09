//! Reading and writing each file format.

pub mod dotenv;
pub mod json;
pub mod yaml;

use std::path::Path;

/// A file format sops supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Yaml,
    Json,
    Dotenv,
    Ini,
    Binary,
}

impl Format {
    /// The format sops picks for a path: `.yaml`/`.yml`, `.json`, `.env` (also `x.env`
    /// as a whole name).
    pub fn from_path(path: &Path) -> Option<Format> {
        let name = path.file_name()?.to_str()?;
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        match ext {
            "yaml" | "yml" => Some(Format::Yaml),
            "json" => Some(Format::Json),
            "env" => Some(Format::Dotenv),
            _ if name == ".env" => Some(Format::Dotenv),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_from_paths() {
        assert_eq!(Format::from_path(Path::new("a/b.yaml")), Some(Format::Yaml));
        assert_eq!(Format::from_path(Path::new("b.yml")), Some(Format::Yaml));
        assert_eq!(
            Format::from_path(Path::new("b.sops.json")),
            Some(Format::Json)
        );
        assert_eq!(
            Format::from_path(Path::new("prod.env")),
            Some(Format::Dotenv)
        );
        assert_eq!(Format::from_path(Path::new(".env")), Some(Format::Dotenv));
        assert_eq!(Format::from_path(Path::new("notes.txt")), None);
    }
}
