//! Finding or installing a verified `sops`.

mod common;

use common::http::{Reply, Server, refused_url};
use klavo::Error;
use klavo::sops::{
    Pin, Source, from_override, install, install_with_body_timeout, install_with_cap,
    installed_path, pin,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const BODY: &[u8] = b"fake sops";

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn test_pin() -> Pin {
    Pin {
        version: "9.9.9",
        asset: "sops-v9.9.9.test",
        sha256: Box::leak(sha(BODY).into_boxed_str()),
    }
}

/// A fresh Klavo home whose name contains a space.
fn home(name: &str) -> PathBuf {
    common::temp_dir(name).join("klavo home")
}

fn source(server: &Server) -> Source {
    Source {
        base_url: server.url(),
    }
}

fn no_progress() -> impl FnMut(u64) {
    |_| {}
}

fn entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn installs_once_and_reuses() {
    let server = Server::start(Reply::Bytes(BODY.to_vec()));
    let home = home("sops-once");
    let pin = test_pin();
    let mut downloads = Vec::new();

    let path = install(&home, &pin, &source(&server), &mut |n| downloads.push(n)).unwrap();
    let exe = if cfg!(windows) { "sops.exe" } else { "sops" };
    assert_eq!(path, home.join("sops").join("9.9.9").join(exe));
    assert_eq!(path, installed_path(&home, &pin));
    assert_eq!(std::fs::read(&path).unwrap(), BODY);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o111, 0o111, "{mode:o}");
    }
    assert_eq!(server.count(), 1);
    assert_eq!(downloads, vec![BODY.len() as u64]);

    let again = install(&home, &pin, &source(&server), &mut |n| downloads.push(n)).unwrap();
    assert_eq!(again, path);
    assert_eq!(server.count(), 1, "the second call must not download");
    assert_eq!(downloads.len(), 1);
}

#[test]
fn checksum_mismatch_installs_nothing() {
    let server = Server::start(Reply::Bytes(b"something else".to_vec()));
    let home = home("sops-mismatch");
    let pin = test_pin();
    let err = install(&home, &pin, &source(&server), &mut no_progress()).unwrap_err();
    match &err {
        Error::SopsChecksum {
            url,
            expected,
            actual,
        } => {
            assert!(url.ends_with("/v9.9.9/sops-v9.9.9.test"), "{url}");
            assert_eq!(expected, pin.sha256);
            assert_eq!(*actual, sha(b"something else"));
        }
        other => panic!("{other}"),
    }
    assert!(err.to_string().contains("Nothing was installed"));
    let dir = installed_path(&home, &pin);
    assert!(!dir.exists());
    assert_eq!(entries(dir.parent().unwrap()), Vec::<String>::new());
}

#[test]
fn download_failure_explains_manual_install() {
    let pin = test_pin();
    let missing = Server::start(Reply::NotFound);
    let dropped = Server::start(Reply::Drop);
    let refused = Source {
        base_url: refused_url(),
    };
    for (name, source) in [
        ("sops-404", source(&missing)),
        ("sops-drop", source(&dropped)),
        ("sops-refused", refused),
    ] {
        let home = home(name);
        let err = install(&home, &pin, &source, &mut no_progress()).unwrap_err();
        assert!(matches!(err, Error::SopsDownload { .. }), "{name}: {err}");
        let text = err.to_string();
        let url = format!("{}/v9.9.9/sops-v9.9.9.test", source.base_url);
        let dest = installed_path(&home, &pin);
        assert!(text.contains(&url), "{text}");
        assert!(text.contains(pin.sha256), "{text}");
        assert!(text.contains(&dest.display().to_string()), "{text}");
        assert!(text.contains("KLAVO_SOPS"), "{text}");
        assert!(!dest.exists());
    }
}

#[test]
fn oversized_download_is_refused() {
    let server = Server::start(Reply::Bytes(vec![7u8; 4096]));
    let home = home("sops-big");
    let pin = test_pin();
    let err =
        install_with_cap(&home, &pin, &source(&server), &mut no_progress(), 1024).unwrap_err();
    assert!(matches!(err, Error::SopsDownload { .. }), "{err}");
    assert!(!installed_path(&home, &pin).exists());
    assert_eq!(
        entries(installed_path(&home, &pin).parent().unwrap()),
        Vec::<String>::new()
    );
}

#[test]
fn stalled_body_times_out() {
    let server = Server::start(Reply::Stall);
    let home = home("sops-stall");
    let pin = test_pin();
    let started = std::time::Instant::now();
    let err = install_with_body_timeout(
        &home,
        &pin,
        &source(&server),
        &mut no_progress(),
        std::time::Duration::from_secs(1),
    )
    .unwrap_err();
    assert!(matches!(err, Error::SopsDownload { .. }), "{err}");
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    assert!(!installed_path(&home, &pin).exists());
    assert_eq!(
        entries(installed_path(&home, &pin).parent().unwrap()),
        Vec::<String>::new()
    );
}

#[test]
fn install_races_end_with_one_good_binary() {
    let server = Server::start(Reply::Bytes(BODY.to_vec()));
    let home = home("sops-race");
    let pin = test_pin();
    let source = source(&server);
    let barrier = std::sync::Barrier::new(4);
    let paths: Vec<PathBuf> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    install(&home, &pin, &source, &mut no_progress()).unwrap()
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert!(paths.iter().all(|p| *p == paths[0]));
    assert_eq!(sha(&std::fs::read(&paths[0]).unwrap()), sha(BODY));
    assert_eq!(entries(paths[0].parent().unwrap()).len(), 1);
}

#[test]
fn stale_part_files_are_ignored_and_cleaned() {
    let server = Server::start(Reply::Bytes(BODY.to_vec()));
    let home = home("sops-stale");
    let pin = test_pin();
    let dir = installed_path(&home, &pin).parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir).unwrap();
    let stale = dir.join(".sops-x.part");
    let file = std::fs::File::create(&stale).unwrap();
    std::io::Write::write_all(&mut &file, b"garbage").unwrap();
    file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600))
        .unwrap();
    drop(file);

    let path = install(&home, &pin, &source(&server), &mut no_progress()).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), BODY);
    assert!(!stale.exists());
}

#[test]
fn mirror_replaces_the_base_url() {
    let server = Server::start(Reply::Bytes(BODY.to_vec()));
    let home = home("sops-mirror");
    install(&home, &test_pin(), &source(&server), &mut no_progress()).unwrap();
    assert_eq!(server.requests(), vec!["/v9.9.9/sops-v9.9.9.test"]);
}

#[test]
fn override_requires_3_13_or_newer() {
    let real = common::sops_path();
    assert_eq!(from_override(&real).unwrap(), real);

    let dir = common::temp_dir("sops-override");
    let missing = dir.join("no-such-sops");
    match from_override(&missing).unwrap_err() {
        Error::SopsOverride { path, .. } => assert!(path.contains("no-such-sops"), "{path}"),
        other => panic!("{other}"),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let old = dir.join("sops");
        std::fs::write(&old, "#!/bin/sh\necho \"sops 3.12.9\"\n").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = from_override(&old).unwrap_err();
        assert!(matches!(err, Error::SopsOverride { .. }), "{err}");
        let text = err.to_string();
        assert!(text.contains("3.12.9") && text.contains("3.13.0"), "{text}");
    }
}

#[test]
fn pin_matches_the_release_table() {
    let (asset, sha256) = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        (
            "sops-v3.13.3.darwin.arm64",
            "b97c0d434aab577dc40310e8d22ff9e45eef4c80638ab978daae9b4681c59286",
        )
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        (
            "sops-v3.13.3.darwin.amd64",
            "42162d5cef10b74fcf80a045a70e658d7ce6e63d6ea1be6f347e44015714468d",
        )
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        (
            "sops-v3.13.3.linux.amd64",
            "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b",
        )
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        (
            "sops-v3.13.3.linux.arm64",
            "53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77",
        )
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        (
            "sops-v3.13.3.amd64.exe",
            "a4a9a398858fe8b2ef72d9686d930bf7c5cece9be74ad83ac3b53cfdd70e6b1c",
        )
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        (
            "sops-v3.13.3.arm64.exe",
            "7f936a0d08edbeba3eb8f50bad1fe71eba83a140a80dfd17051f3bdb4facb08a",
        )
    } else {
        assert!(matches!(
            pin::current(),
            Err(Error::SopsUnsupportedPlatform { .. })
        ));
        return;
    };
    let pin = pin::current().unwrap();
    assert_eq!(pin.version, "3.13.3");
    assert_eq!(pin.asset, asset);
    assert_eq!(pin.sha256, sha256);
}
