//! Age keys given directly, for machines and CI (design §7.8), and the key
//! file sops reads by default.

use crate::Error;
use crate::agent::discover::{Os, home_dir};
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// The directory sops looks in for `sops/age/keys.txt`: `XDG_CONFIG_HOME` if
/// set (except on Windows), else Go's `os.UserConfigDir()`.
pub fn user_config_dir(os: Os, var: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let set = |name: &str| var(name).filter(|v| !v.is_empty());
    if os != Os::Windows {
        if let Some(xdg) = set("XDG_CONFIG_HOME") {
            return Some(PathBuf::from(xdg));
        }
    }
    match os {
        Os::Windows => set("AppData").map(PathBuf::from),
        _ => {
            let home = home_dir(os, &|n| set(n).map(Into::into))?;
            Some(match os {
                Os::MacOs => home.join("Library/Application Support"),
                _ => home.join(".config"),
            })
        }
    }
}

fn parse_keys(text: &str, origin: &str, out: &mut Vec<age::x25519::Identity>) -> Result<(), Error> {
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        // Only native age keys are Klavo's; plugin identities
        // (`AGE-PLUGIN-…`) and anything else are left to sops.
        if !line.starts_with("AGE-SECRET-KEY-1") {
            continue;
        }
        let id = age::x25519::Identity::from_str(line).map_err(|_| Error::BadAgeKey {
            origin: origin.to_string(),
            line: i + 1,
        })?;
        out.push(id);
    }
    Ok(())
}

/// Age identities from `KLAVO_AGE_KEY`, `SOPS_AGE_KEY`, the file named by
/// `SOPS_AGE_KEY_FILE`, and sops's default key file under `config_dir`, in
/// that order. Missing ones are skipped.
pub fn env_identities(
    var: &dyn Fn(&str) -> Option<String>,
    read: &dyn Fn(&Path) -> std::io::Result<String>,
    config_dir: Option<&Path>,
) -> Result<Vec<age::x25519::Identity>, Error> {
    let mut ids = Vec::new();
    for name in ["KLAVO_AGE_KEY", "SOPS_AGE_KEY"] {
        if let Some(text) = var(name) {
            parse_keys(&text, name, &mut ids)?;
        }
    }
    let mut files: Vec<PathBuf> = Vec::new();
    if let Some(path) = var("SOPS_AGE_KEY_FILE").filter(|p| !p.is_empty()) {
        files.push(PathBuf::from(path));
    }
    if let Some(dir) = config_dir {
        files.push(dir.join("sops").join("age").join("keys.txt"));
    }
    for path in files {
        let text = match read(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(Error::KeyFile {
                    path: path.display().to_string(),
                    source: e,
                });
            }
        };
        parse_keys(&text, &path.display().to_string(), &mut ids)?;
    }
    Ok(ids)
}
