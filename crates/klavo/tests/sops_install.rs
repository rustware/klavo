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
    Source::Url(server.url())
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
    let refused = Source::Url(refused_url());
    for (name, source) in [
        ("sops-404", source(&missing)),
        ("sops-drop", source(&dropped)),
        ("sops-refused", refused),
    ] {
        let home = home(name);
        let err = install(&home, &pin, &source, &mut no_progress()).unwrap_err();
        assert!(matches!(err, Error::SopsDownload { .. }), "{name}: {err}");
        let text = err.to_string();
        let Source::Url(base) = &source else {
            unreachable!()
        };
        let tried = format!("{base}/v9.9.9/sops-v9.9.9.test");
        let official = "https://github.com/getsops/sops/releases/download/v9.9.9/sops-v9.9.9.test";
        let dest = installed_path(&home, &pin);
        assert!(text.contains(&tried), "{text}");
        assert!(
            text.contains(&format!("Download {official} yourself")),
            "{text}"
        );
        assert!(text.contains("KLAVO_SOPS_MIRROR=<"), "{text}");
        assert!(text.contains(pin.sha256), "{text}");
        assert!(
            text.contains("KLAVO_SOPS to the path of your own sops 3.13.2 or newer"),
            "{text}"
        );
        // Placing the file there by hand gives a sops that can't run.
        assert!(!text.contains(&dest.display().to_string()), "{text}");
        assert!(!dest.exists());
    }
}

/// A folder holding the release file, as someone without network access
/// downloads it by hand. Its mode is the one a browser gives a download.
fn folder_with(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = common::temp_dir(&format!("{name}-src")).join("download folder");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("sops-v9.9.9.test");
    std::fs::write(&file, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    dir
}

#[test]
fn installs_from_a_local_folder() {
    let dir = folder_with("sops-folder", BODY);
    #[cfg(target_os = "macos")]
    {
        let quarantine = std::process::Command::new("xattr")
            .args(["-w", "com.apple.quarantine", "0081;00000000;Browser;"])
            .arg(dir.join("sops-v9.9.9.test"))
            .status()
            .unwrap();
        assert!(quarantine.success());
    }
    let home = home("sops-folder");
    let pin = test_pin();
    let mut sizes = Vec::new();
    let path = install(&home, &pin, &Source::Folder(dir.clone()), &mut |n| {
        sizes.push(n)
    })
    .unwrap();
    assert_eq!(path, installed_path(&home, &pin));
    assert_eq!(std::fs::read(&path).unwrap(), BODY);
    assert_eq!(sizes, vec![BODY.len() as u64]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o111, 0o111, "{mode:o}");
    }
    #[cfg(target_os = "macos")]
    {
        let attrs = std::process::Command::new("xattr")
            .arg(&path)
            .output()
            .unwrap();
        let attrs = String::from_utf8_lossy(&attrs.stdout);
        assert!(!attrs.contains("com.apple.quarantine"), "{attrs}");
    }
    // The file in the folder is left as it was.
    assert_eq!(std::fs::read(dir.join("sops-v9.9.9.test")).unwrap(), BODY);
}

#[test]
fn wrong_bytes_in_a_local_folder_install_nothing() {
    let dir = folder_with("sops-folder-wrong", b"something else");
    let home = home("sops-folder-wrong");
    let pin = test_pin();
    let err = install(
        &home,
        &pin,
        &Source::Folder(dir.clone()),
        &mut no_progress(),
    )
    .unwrap_err();
    match &err {
        Error::SopsChecksum { url, actual, .. } => {
            assert!(url.contains("sops-v9.9.9.test"), "{url}");
            assert_eq!(*actual, sha(b"something else"));
        }
        other => panic!("{other}"),
    }
    let dest = installed_path(&home, &pin);
    assert!(!dest.exists());
    assert_eq!(entries(dest.parent().unwrap()), Vec::<String>::new());
}

#[test]
fn a_folder_without_the_release_file_says_what_to_put_there() {
    let dir = common::temp_dir("sops-folder-empty");
    let home = home("sops-folder-empty");
    let pin = test_pin();
    let err = install(
        &home,
        &pin,
        &Source::Folder(dir.clone()),
        &mut no_progress(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::SopsDownload { .. }), "{err}");
    let text = err.to_string();
    assert!(
        text.contains(&dir.join("sops-v9.9.9.test").display().to_string()),
        "{text}"
    );
    assert!(!installed_path(&home, &pin).exists());
}

#[test]
fn mirror_is_a_url_or_an_absolute_folder() {
    assert!(matches!(
        Source::parse("https://mirror.example/sops"),
        Source::Url(url) if url == "https://mirror.example/sops"
    ));
    let folder = std::env::temp_dir().join("sops downloads");
    assert!(matches!(
        Source::parse(&format!("  {}  ", folder.display())),
        Source::Folder(path) if path == folder
    ));
}

/// A mirror's address may carry a user name and password; errors never
/// show them.
#[test]
fn errors_never_show_a_mirror_password() {
    let pin = test_pin();
    let missing = Server::start(Reply::NotFound);
    let wrong = Server::start(Reply::Bytes(b"something else".to_vec()));
    for (name, server) in [
        ("sops-userinfo-404", &missing),
        ("sops-userinfo-sum", &wrong),
    ] {
        let base = server
            .url()
            .replace("http://", "http://mirror-user:hunter2@");
        let err = install(&home(name), &pin, &Source::Url(base), &mut no_progress()).unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains("mirror-user"), "{text}");
        assert!(
            text.contains(&format!("{}/v9.9.9/sops-v9.9.9.test", server.url())),
            "{text}"
        );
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
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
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
fn an_installed_sops_that_changed_is_refused() {
    let server = Server::start(Reply::Bytes(BODY.to_vec()));
    let home = home("sops-changed");
    let pin = test_pin();
    let path = install(&home, &pin, &source(&server), &mut no_progress()).unwrap();
    std::fs::write(&path, b"tampered").unwrap();

    match install(&home, &pin, &source(&server), &mut no_progress()).unwrap_err() {
        Error::SopsChanged {
            expected, actual, ..
        } => {
            assert_eq!(expected, pin.sha256);
            assert_eq!(actual, sha(b"tampered"));
        }
        other => panic!("{other}"),
    }
    assert_eq!(server.count(), 1);
}

#[test]
fn override_must_be_a_full_path() {
    for relative in ["tools/sops", "sops"] {
        match from_override(Path::new(relative)).unwrap_err() {
            Error::SopsOverride { problem, .. } => {
                assert!(problem.contains("isn't a full path"), "{problem}")
            }
            other => panic!("{other}"),
        }
    }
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
        assert!(text.contains("3.12.9") && text.contains("3.13.2"), "{text}");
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

/// CI runs the tests against the oldest `sops` that `KLAVO_SOPS` accepts.
#[test]
fn ci_tests_the_oldest_accepted_sops() {
    let ci = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../.github/workflows/ci.yml"
    ))
    .unwrap();
    assert!(
        ci.contains(&format!("SOPS_VERSION: {}\n", pin::MINIMUM)),
        "ci.yml doesn't test sops {}",
        pin::MINIMUM
    );
    assert!(ci.contains("KLAVO_TEST_SOPS="), "{ci}");
    assert!(ci.contains("sha256sum -c"), "{ci}");
}
