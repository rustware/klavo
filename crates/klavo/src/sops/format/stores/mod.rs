//! Reading and writing each file format.

pub(crate) mod dotenv;
pub(crate) mod json;
pub(crate) mod yaml;

use std::path::Path;

/// Whether `s` looks like an encrypted sops value.
pub(crate) fn is_enc(s: &str) -> bool {
    s.starts_with("ENC[AES256_GCM,") && s.ends_with(']')
}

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
    /// The format sops picks for a path, going by its extension (compared
    /// case-sensitively): `.yaml`/`.yml`, `.json`, `.env` (also a file named
    /// `.env`) and `.ini`. Every other file is stored whole, as binary.
    pub fn from_path(path: &Path) -> Format {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        match ext {
            "yaml" | "yml" => Format::Yaml,
            "json" => Format::Json,
            "env" => Format::Dotenv,
            "ini" => Format::Ini,
            _ if path.file_name().and_then(|n| n.to_str()) == Some(".env") => Format::Dotenv,
            _ => Format::Binary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_from_paths() {
        assert_eq!(Format::from_path(Path::new("a/b.yaml")), Format::Yaml);
        assert_eq!(Format::from_path(Path::new("b.yml")), Format::Yaml);
        assert_eq!(Format::from_path(Path::new("b.sops.json")), Format::Json);
        assert_eq!(Format::from_path(Path::new("prod.env")), Format::Dotenv);
        assert_eq!(Format::from_path(Path::new(".env")), Format::Dotenv);
        assert_eq!(Format::from_path(Path::new("notes.txt")), Format::Binary);
    }
}
