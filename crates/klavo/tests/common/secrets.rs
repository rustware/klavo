//! Encrypted fixtures written by the real `sops` with test identities.

use age::x25519::Identity;
use std::path::Path;

use klavo::config::{Group, Klavo, Machine, Person, SopsYaml};
use klavo::key::Salt;
use klavo::sops::format::{Format, Rules};
use klavo::sops::{AgeKeys, SopsFailure};

use super::fake_agent::{proof, seeded_key};

pub struct Team {
    pub ana: Identity,
    pub ci: Identity,
    pub stranger: Identity,
    pub klavo: Klavo,
}

impl Team {
    pub fn pub_of(id: &Identity) -> String {
        id.to_public().to_string()
    }
}

fn group(name: &str, paths: &[&str], members: &[&str]) -> Group {
    Group {
        name: name.into(),
        paths: paths.iter().map(|s| s.to_string()).collect(),
        members: members.iter().map(|s| s.to_string()).collect(),
    }
}

/// ana (person), ci (machine), and a stranger who is nobody; group
/// `staging` = `secrets/staging/**` for ana + ci.
pub fn team() -> Team {
    let ana = Identity::generate();
    let ci = Identity::generate();
    let stranger = Identity::generate();
    let ssh = klavo::agent::AgentKey {
        blob: seeded_key(1).public_key().to_bytes().unwrap(),
        comment: String::new(),
    }
    .public_line();
    let salt = Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap();
    let mut klavo = Klavo::new();
    klavo
        .add_person(Person {
            salt: Some(salt.clone()),
            name: "ana".into(),
            ssh,
            age: Team::pub_of(&ana),
            proof: Some(proof(&seeded_key(1), &Team::pub_of(&ana), &salt)),
        })
        .unwrap();
    klavo
        .add_machine(Machine {
            name: "ci".into(),
            age: Team::pub_of(&ci),
        })
        .unwrap();
    klavo
        .add_group(group("staging", &["secrets/staging/**"], &["ana", "ci"]))
        .unwrap();
    Team {
        ana,
        ci,
        stranger,
        klavo,
    }
}

/// A `.sops.yaml` for `klavo`, followed by one unmanaged rule per regex.
pub fn sops_yaml(klavo: &Klavo, unmanaged_regexes: &[&str]) -> String {
    let mut text = SopsYaml::new_file(klavo).unwrap();
    for re in unmanaged_regexes {
        text.push_str(&format!("  - path_regex: {re}\n    age: {}\n", other_age()));
    }
    text
}

fn other_age() -> String {
    Team::pub_of(&Identity::generate())
}

/// `src` encrypted for `recipients` with `rules`, by the real `sops`.
pub fn encrypt(format: Format, src: &str, rules: &Rules, recipients: &[&Identity]) -> String {
    let keys: Vec<String> = recipients.iter().map(|i| Team::pub_of(i)).collect();
    encrypt_for_keys(format, src, rules, &keys)
}

/// Like [`encrypt`], for public keys only.
pub fn encrypt_for_keys(format: Format, src: &str, rules: &Rules, keys: &[String]) -> String {
    super::sops()
        .encrypt(src.as_bytes(), format, keys, rules)
        .unwrap_or_else(|e| panic!("sops can't encrypt the fixture: {e}"))
}

/// A YAML file encrypted with sops's default rules.
pub fn encrypt_yaml(src: &str, recipients: &[&Identity]) -> String {
    encrypt(Format::Yaml, src, &Rules::sops_default(), recipients)
}

/// A YAML file whose metadata also holds a KMS key. Only its metadata is
/// read: the KMS entry is written in by hand, so nothing can decrypt it.
pub fn encrypt_with_kms(src: &str, recipients: &[&Identity]) -> String {
    let text = encrypt_yaml(src, recipients);
    assert!(text.contains("\nsops:\n"), "sops wrote no sops block");
    text.replacen(
        "\nsops:\n",
        "\nsops:\n    kms:\n        - arn: arn:aws:kms:eu-west-1:111122223333:key/x\n",
        1,
    )
}

/// What sops writes for a file whose extension it doesn't know (`.key`,
/// `.pem`, `.txt`, `.env.production`, …): its "binary" store, a JSON
/// document with the whole content encrypted under `data`.
pub fn sops_binary(content: &str, keys: &[String]) -> String {
    // sops stores no encryption rules for a file it keeps whole.
    encrypt_for_keys(Format::Binary, content, &Rules::default(), keys)
}

/// What sops writes for an `.ini` file: values encrypted in place, and the
/// metadata flattened into a `[sops]` section.
///
/// sops ends INI lines with `\r\n` on Windows; the text is returned with
/// `\n` everywhere, so tests can edit it the same way on every system.
pub fn sops_ini(keys: &[String]) -> String {
    encrypt_for_keys(
        Format::Ini,
        "[db]\npassword = x\n",
        &Rules::sops_default(),
        keys,
    )
    .replace("\r\n", "\n")
}

/// The file at `path` decrypted by the real `sops` with `id`, as text; the
/// format comes from the file's name.
pub fn decrypt(path: &Path, id: &Identity) -> String {
    try_decrypt(path, id).unwrap_or_else(|e| panic!("sops can't decrypt {}: {e}", path.display()))
}

/// Like [`decrypt`], keeping `sops`'s failure.
pub fn try_decrypt(path: &Path, id: &Identity) -> Result<String, SopsFailure> {
    let keys = AgeKeys::from_identities(std::slice::from_ref(id));
    let plain = super::sops().decrypt(path, Format::from_path(path), &keys)?;
    Ok(String::from_utf8(plain.to_vec()).expect("the plaintext is text"))
}

/// `text`, a dotenv sops file `id` can decrypt, with its first encrypted
/// comment replaced by one that decrypts to `forged`, with the file's own
/// data key, as anyone holding a public key of the file could write it.
/// `sops set` encrypts `forged` as the value of the key `""`, whose
/// additional data (`:`) is a top-level comment's; that value becomes the
/// comment. The MAC doesn't cover comments, so it still matches.
pub fn with_forged_comment(text: &str, id: &Identity, forged: &str) -> String {
    use age::secrecy::ExposeSecret;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("forged.env");
    std::fs::write(&path, text).unwrap();
    let value = serde_json::to_string(forged).unwrap();
    let out = std::process::Command::new(super::sops_path())
        .arg("set")
        .arg(&path)
        .arg("[\"\"]")
        .arg(&value)
        .current_dir(dir.path())
        .env("SOPS_AGE_KEY", id.to_string().expose_secret())
        .env_remove("SOPS_AGE_KEY_FILE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sops set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let set = std::fs::read_to_string(&path).unwrap();
    let enc = set
        .lines()
        .find_map(|l| l.strip_prefix('='))
        .expect("sops wrote the value")
        .replace(",type:str]", ",type:comment]");
    let mut done = false;
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            if !done && line.starts_with("#ENC[") {
                done = true;
                format!("#{enc}")
            } else {
                line.to_string()
            }
        })
        .collect();
    assert!(done, "no encrypted comment in the file");
    lines.join("\n") + "\n"
}

/// `text`, a YAML sops file, with the value of the top-level `key` marked
/// as an integer instead of a string: the MAC still matches, but sops then
/// fails while decrypting it, quoting the plaintext in its message.
pub fn retyped(text: &str, key: &str) -> String {
    let start = format!("{key}: ENC[");
    let mut done = false;
    let out: Vec<String> = text
        .lines()
        .map(|line| {
            if !done && line.trim_start().starts_with(&start) {
                done = true;
                line.replace(",type:str]", ",type:int]")
            } else {
                line.to_string()
            }
        })
        .collect();
    assert!(done, "no encrypted `{key}` in the file");
    out.join("\n") + "\n"
}

/// What sops writes for an `.ini` file, with an AWS KMS key added to its
/// `[sops]` section and emptied again in a later `[SOPS]` section. sops
/// matches section names exactly, so it reads `[SOPS]` as data and would
/// reach for the KMS key.
pub fn sops_ini_with_hidden_kms(keys: &[String]) -> String {
    let text = sops_ini(keys);
    let kms = "kms__list_0__map_arn        = arn:aws:kms:us-east-1:111122223333:key/x\nkms__list_0__map_created_at = 2026-12-09T11:40:47Z\nkms__list_0__map_enc        = AQICAHhKMSDATAKEY\n";
    assert!(text.contains("\n[sops]\n"), "sops wrote no [sops] section");
    let text = text.replacen("\n[sops]\n", &format!("\n[sops]\n{kms}"), 1);
    format!(
        "{text}\n[SOPS]\nkms__list_0__map_arn =\nkms__list_0__map_created_at =\nkms__list_0__map_enc =\n"
    )
}

/// Real `sops` INI output for `keys`, with a value spanning lines added in a
/// data section: a file Klavo can't check, though it lists only age keys.
pub fn sops_ini_with_multiline_value(keys: &[String]) -> String {
    format!("{}\n[notes]\ntext = `two\nlines`\n", sops_ini(keys))
}
