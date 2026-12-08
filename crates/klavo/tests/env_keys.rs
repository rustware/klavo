mod common;

use age::secrecy::ExposeSecret;
use klavo::Error;
use klavo::agent::discover::Os;
use klavo::key::{env_identities, user_config_dir};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

fn secret() -> (String, String) {
    let id = age::x25519::Identity::generate();
    (
        id.to_string().expose_secret().to_string(),
        id.to_public().to_string(),
    )
}

fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |k| map.get(k).cloned()
}

fn no_files(_: &Path) -> std::io::Result<String> {
    Err(std::io::ErrorKind::NotFound.into())
}

fn publics(ids: &[age::x25519::Identity]) -> Vec<String> {
    ids.iter().map(|i| i.to_public().to_string()).collect()
}

#[test]
fn env_order_and_comments() {
    let (a, a_pub) = secret();
    let (b, b_pub) = secret();
    let klavo = format!("# created by a test\n{a}\n");
    let ids = env_identities(
        &vars(&[("KLAVO_AGE_KEY", &klavo), ("SOPS_AGE_KEY", &b)]),
        &no_files,
        None,
    )
    .unwrap();
    assert_eq!(publics(&ids), [a_pub, b_pub]);
}

#[test]
fn key_file_variable() {
    let (a, a_pub) = secret();
    let read = move |p: &Path| {
        assert_eq!(p, Path::new("/keys.txt"));
        Ok(format!("{a}\n"))
    };
    let ids = env_identities(&vars(&[("SOPS_AGE_KEY_FILE", "/keys.txt")]), &read, None).unwrap();
    assert_eq!(publics(&ids), [a_pub]);
}

#[test]
fn env_bad_line_hides_value() {
    let Err(err) = env_identities(
        &vars(&[("KLAVO_AGE_KEY", "AGE-SECRET-KEY-1BROKEN")]),
        &no_files,
        None,
    ) else {
        panic!("a broken key must be refused");
    };
    assert!(
        matches!(err, Error::BadAgeKey { ref origin, line: 1 } if origin == "KLAVO_AGE_KEY"),
        "{err:?}"
    );
    assert!(!err.to_string().contains("BROKEN"));
    assert!(!format!("{err:?}").contains("BROKEN"));
}

#[test]
fn sops_default_key_file() {
    let (a, a_pub) = secret();
    let dir = PathBuf::from("/cfg");
    let read = move |p: &Path| {
        if p == Path::new("/cfg/sops/age/keys.txt") {
            Ok(a.clone())
        } else {
            Err(std::io::ErrorKind::NotFound.into())
        }
    };
    let ids = env_identities(&vars(&[]), &read, Some(&dir)).unwrap();
    assert_eq!(publics(&ids), [a_pub]);
}

#[test]
fn nothing_set_is_empty() {
    assert!(
        env_identities(&vars(&[]), &no_files, Some(Path::new("/none")))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn user_config_dir_per_os() {
    let home = vars(&[("HOME", "/h"), ("AppData", r"C:\Users\x\AppData\Roaming")]);
    assert_eq!(
        user_config_dir(Os::Linux, &home),
        Some(PathBuf::from("/h/.config"))
    );
    assert_eq!(
        user_config_dir(Os::MacOs, &home),
        Some(PathBuf::from("/h/Library/Application Support"))
    );
    assert_eq!(
        user_config_dir(Os::Windows, &home),
        Some(PathBuf::from(r"C:\Users\x\AppData\Roaming"))
    );
    let xdg = vars(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/x")]);
    assert_eq!(user_config_dir(Os::Linux, &xdg), Some(PathBuf::from("/x")));
    assert_eq!(user_config_dir(Os::MacOs, &xdg), Some(PathBuf::from("/x")));
}

#[test]
fn plugin_identity_lines_skipped() {
    let (a, a_pub) = secret();
    let read = |p: &Path| {
        if p == Path::new("/cfg/sops/age/keys.txt") {
            Ok("# yubikey\nAGE-PLUGIN-YUBIKEY-1QQQQQQ\n".to_string())
        } else {
            Err(std::io::ErrorKind::NotFound.into())
        }
    };
    let ids = env_identities(
        &vars(&[("KLAVO_AGE_KEY", &a)]),
        &read,
        Some(Path::new("/cfg")),
    )
    .unwrap();
    assert_eq!(publics(&ids), [a_pub]);
}
