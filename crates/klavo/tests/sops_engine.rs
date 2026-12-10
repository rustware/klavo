//! The engine that runs the real `sops` for decrypt, encrypt and updatekeys.

mod common;

#[cfg(unix)]
use age::secrecy::ExposeSecret;
use age::x25519::Identity;
use klavo::sops::format::{Format, Rules, SopsFile};
use klavo::sops::{AgeKeys, LazySops, Sops, SopsFailure};
use std::cell::Cell;
use std::path::PathBuf;

fn recipient(id: &Identity) -> String {
    id.to_public().to_string()
}

fn write_file(dir: &tempfile::TempDir, name: &str, text: &str) -> PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, text).unwrap();
    path
}

fn encrypt(sops: &Sops, plain: &[u8], format: Format, ids: &[&Identity]) -> String {
    let recipients: Vec<String> = ids.iter().map(|i| recipient(i)).collect();
    sops.encrypt(plain, format, &recipients, &Rules::sops_default())
        .unwrap_or_else(|e| panic!("encrypt failed: {e:?}"))
}

fn decrypt(sops: &Sops, text: &str, format: Format, id: &Identity) -> Result<Vec<u8>, SopsFailure> {
    let dir = tempfile::tempdir().unwrap();
    let file = write_file(&dir, "enc", text);
    let keys = AgeKeys::from_identities(std::slice::from_ref(id));
    sops.decrypt(&file, format, &keys).map(|z| z.to_vec())
}

#[test]
fn round_trips_every_format() {
    let sops = common::sops();
    let id = Identity::generate();
    let cases: Vec<(Format, Vec<u8>)> = vec![
        (Format::Yaml, b"a: 1\nb: two\n".to_vec()),
        (
            Format::Json,
            b"{\n\t\"a\": 1,\n\t\"b\": \"two\"\n}\n".to_vec(),
        ),
        (Format::Dotenv, b"A=1\n".to_vec()),
        (Format::Ini, b"[s]\nA = 1\n".to_vec()),
        (Format::Binary, b"bin\0ary\xff\x01 data".to_vec()),
    ];
    for (format, plain) in cases {
        let text = encrypt(&sops, &plain, format, &[&id]);
        assert!(text.contains("ENC[AES256_GCM"), "{format:?}: {text}");
        let back = decrypt(&sops, &text, format, &id).unwrap();
        if format == Format::Yaml {
            // sops normalises YAML; a second round trip must agree with the first.
            let again = encrypt(&sops, &back, format, &[&id]);
            assert_eq!(decrypt(&sops, &again, format, &id).unwrap(), back);
        } else if format == Format::Ini {
            // sops ends INI lines with `\r\n` on Windows.
            let back = String::from_utf8(back).unwrap().replace("\r\n", "\n");
            assert_eq!(back.as_bytes(), plain, "{format:?}");
        } else {
            assert_eq!(back, plain, "{format:?}");
        }
    }
}

#[test]
fn encrypt_uses_exactly_the_given_recipients_and_rules() {
    let sops = common::sops();
    let ids = [
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    ];
    let recipients: Vec<String> = ids.iter().map(recipient).collect();
    let rules = Rules {
        encrypted_regex: Some("^(A|B)$".into()),
        ..Rules::default()
    };
    let text = sops
        .encrypt(b"A: 1\nB: 2\nC: 3\n", Format::Yaml, &recipients, &rules)
        .unwrap();
    let file = SopsFile::parse(Format::Yaml, &text).unwrap();
    let mut got = file.recipients();
    got.sort();
    let mut want = recipients;
    want.sort();
    assert_eq!(got, want);
    assert_eq!(file.metadata.rules, rules);
}

#[test]
fn updatekeys_adds_without_touching_values() {
    let sops = common::sops();
    let (one, two) = (Identity::generate(), Identity::generate());
    let original = encrypt(&sops, b"a: 1\nb: two\n", Format::Yaml, &[&one]);
    let dir = tempfile::tempdir().unwrap();
    let file = write_file(&dir, "secrets.yaml", &original);
    let keys = AgeKeys::from_identities(std::slice::from_ref(&one));
    let both = [recipient(&one), recipient(&two)];
    let updated = sops
        .updatekeys(&file, Format::Yaml, &both, &Rules::sops_default(), &keys)
        .unwrap();

    let enc_lines = |t: &str| -> Vec<String> {
        t.lines()
            .filter(|l| l.contains("ENC["))
            .map(String::from)
            .collect()
    };
    assert_eq!(enc_lines(&original), enc_lines(&updated));
    let mut got = SopsFile::parse(Format::Yaml, &updated)
        .unwrap()
        .recipients();
    got.sort();
    let mut want = both.to_vec();
    want.sort();
    assert_eq!(got, want);
    assert!(decrypt(&sops, &updated, Format::Yaml, &two).is_ok());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
}

#[test]
fn not_a_recipient_is_reported_as_such() {
    let sops = common::sops();
    let (owner, other) = (Identity::generate(), Identity::generate());
    let text = encrypt(&sops, b"a: 1\n", Format::Yaml, &[&owner]);
    assert_eq!(
        decrypt(&sops, &text, Format::Yaml, &other).unwrap_err(),
        SopsFailure::NotARecipient
    );
}

#[test]
fn tampered_file_is_reported_as_tampered() {
    let sops = common::sops();
    let id = Identity::generate();
    let text = encrypt(&sops, b"a: 1\nb: two\n", Format::Yaml, &[&id]);
    let at = text.find("data:").unwrap() + "data:".len();
    let first = text.as_bytes()[at];
    let swap = if first == b'A' { "B" } else { "A" };
    let tampered = format!("{}{}{}", &text[..at], swap, &text[at + 1..]);
    assert_eq!(
        decrypt(&sops, &tampered, Format::Yaml, &id).unwrap_err(),
        SopsFailure::Tampered
    );
}

#[cfg(unix)]
#[test]
fn sops_sees_only_the_allowed_environment() {
    use std::os::unix::fs::PermissionsExt;

    // SAFETY: this test binary's other tests don't read these variables.
    unsafe {
        std::env::set_var("SOPS_AGE_KEY_FILE", "/nonexistent");
        std::env::set_var("SOPS_KMS_ARN", "arn:aws:kms:nowhere");
        std::env::set_var("HOME", "/nonexistent-home");
    }
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("fake-sops");
    std::fs::write(
        &fake,
        "#!/bin/sh\necho \"ARGS $*\"\necho HOMELIST\n/bin/ls -A \"$HOME\"\necho ENV\n/usr/bin/env\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sops = Sops::at(fake);

    let ids = [Identity::generate(), Identity::generate()];
    let keys = AgeKeys::from_identities(&ids);
    let input = write_file(&dir, "enc.yaml", "x: y\n");
    let report = sops.decrypt(&input, Format::Yaml, &keys).unwrap();
    let report = String::from_utf8(report.to_vec()).unwrap();

    let (head, rest) = report.split_once("HOMELIST\n").unwrap();
    let (listing, env) = rest.split_once("ENV\n").unwrap();
    for flag in ["--config", "--input-type", "--output-type", "decrypt"] {
        assert!(head.contains(flag), "{flag} missing in {head}");
    }
    assert_eq!(listing, "", "HOME must be empty");

    // A variable starts at `NAME=`; other lines continue the previous value.
    let mut vars: Vec<(String, String)> = Vec::new();
    for line in env.lines() {
        match line.split_once('=') {
            Some((name, value))
                if !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_alphabetic() || c == '_') =>
            {
                vars.push((name.to_string(), value.to_string()))
            }
            _ => vars.last_mut().unwrap().1.push_str(&format!("\n{line}")),
        }
    }
    // The shell itself adds these to what it passes on.
    vars.retain(|(n, _)| !["PWD", "OLDPWD", "SHLVL", "_"].contains(&n.as_str()));
    let mut names: Vec<&str> = vars.iter().map(|(n, _)| n.as_str()).collect();
    names.sort();
    let mut want = vec![
        "HOME",
        "XDG_CONFIG_HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TMPDIR",
        "TEMP",
        "TMP",
        "SOPS_AGE_KEY",
    ];
    want.sort();
    assert_eq!(names, want);
    let key = vars.iter().find(|(n, _)| n == "SOPS_AGE_KEY").unwrap();
    let joined: Vec<String> = ids
        .iter()
        .map(|i| i.to_string().expose_secret().to_string())
        .collect();
    assert_eq!(key.1, joined.join("\n"));

    // `encrypt` gets no key at all.
    let out = sops
        .encrypt(
            b"x: y\n",
            Format::Yaml,
            &[recipient(&ids[0])],
            &Rules::sops_default(),
        )
        .unwrap();
    assert!(out.contains("ARGS") && out.contains("encrypt"));
    assert!(!out.contains("SOPS_AGE_KEY"));
}

#[test]
fn large_binary_round_trips() {
    use rand::RngCore;
    let sops = common::sops();
    let id = Identity::generate();
    let mut plain = vec![0u8; 2 * 1024 * 1024];
    rand::thread_rng().fill_bytes(&mut plain);
    let text = encrypt(&sops, &plain, Format::Binary, &[&id]);
    assert_eq!(decrypt(&sops, &text, Format::Binary, &id).unwrap(), plain);
}

#[test]
fn lazy_resolves_once() {
    let calls = Cell::new(0);
    let mut lazy = LazySops::new(Box::new(|| {
        calls.set(calls.get() + 1);
        Ok(Sops::at(PathBuf::from("sops")))
    }));
    for _ in 0..3 {
        lazy.get().unwrap();
    }
    assert_eq!(calls.get(), 1);
}

/// A value whose type tag was changed: sops's message about it quotes the
/// plaintext, so the failure is told as a changed file and nothing more.
#[test]
fn a_changed_type_tag_is_reported_as_tampered() {
    let sops = common::sops();
    let id = Identity::generate();
    let text = encrypt(&sops, b"a: SENTINEL-VALUE-42\n", Format::Yaml, &[&id]);
    let retyped = common::secrets::retyped(&text, "a");
    let err = decrypt(&sops, &retyped, Format::Yaml, &id).unwrap_err();
    assert_eq!(err, SopsFailure::Tampered);
    assert!(!format!("{err} {err:?}").contains("SENTINEL"));
}

#[cfg(unix)]
const SENTINEL: &str = "SENTINEL-VALUE-42";

/// A `sops` that prints `stderr` and exits with `code`.
#[cfg(unix)]
fn failing_sops(dir: &std::path::Path, stderr: &str, code: i32) -> Sops {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(format!("sops-{code}-{}", stderr.len()));
    let script = if stderr.is_empty() {
        format!("#!/bin/sh\nexit {code}\n")
    } else {
        format!("#!/bin/sh\necho '{stderr}' >&2\nexit {code}\n")
    };
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    Sops::at(path)
}

#[cfg(unix)]
#[test]
fn sops_messages_never_reach_a_failure() {
    let dir = tempfile::tempdir().unwrap();
    let file = write_file(&dir, "enc.yaml", "a: 1\n");
    let keys = AgeKeys::from_identities(&[Identity::generate()]);
    let recipients = [recipient(&Identity::generate())];
    for message in [
        format!("could not do it: {SENTINEL}"),
        format!("Error walking tree: strconv.Atoi: parsing \"{SENTINEL}\": invalid syntax"),
    ] {
        let sops = failing_sops(dir.path(), &message, 3);
        let decrypted = sops.decrypt(&file, Format::Yaml, &keys).unwrap_err();
        let rekeyed = sops
            .updatekeys(
                &file,
                Format::Yaml,
                &recipients,
                &Rules::sops_default(),
                &keys,
            )
            .unwrap_err();
        let encrypted = sops
            .encrypt(b"a: 1\n", Format::Yaml, &recipients, &Rules::sops_default())
            .unwrap_err();
        for err in [decrypted, rekeyed, encrypted] {
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains(SENTINEL), "{shown}");
            assert_eq!(err, SopsFailure::Exited { code: Some(3) });
            assert_eq!(err.to_string(), "sops exited with status 3");
        }
    }
}

#[cfg(unix)]
#[test]
fn a_silent_failure_still_says_what_happened() {
    let dir = tempfile::tempdir().unwrap();
    let file = write_file(&dir, "enc.yaml", "a: 1\n");
    let keys = AgeKeys::from_identities(&[Identity::generate()]);
    let err = failing_sops(dir.path(), "", 1)
        .decrypt(&file, Format::Yaml, &keys)
        .unwrap_err();
    assert_eq!(err.to_string(), "sops exited with status 1");
}
