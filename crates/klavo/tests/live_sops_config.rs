//! sops follows the `.sops.yaml` Klavo writes. Runs only with
//! `KLAVO_LIVE_SOPS=1` and `sops` on the PATH.

use klavo::config::{Group, Klavo, Machine, SopsYaml};
use klavo_sops::{Format, SopsFile};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

fn recipient() -> String {
    age::x25519::Identity::generate().to_public().to_string()
}

fn sops_recipients(dir: &Path, file: &str) -> BTreeSet<String> {
    let out = Command::new("sops")
        .args(["encrypt", file])
        .current_dir(dir)
        .output()
        .expect("sops must be on the PATH");
    assert!(
        out.status.success(),
        "sops encrypt {file} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    SopsFile::parse(Format::Yaml, &text)
        .unwrap()
        .recipients()
        .into_iter()
        .collect()
}

#[test]
fn sops_follows_generated_rules() {
    if std::env::var("KLAVO_LIVE_SOPS").as_deref() != Ok("1") {
        eprintln!("skipped: set KLAVO_LIVE_SOPS=1 to run against the sops binary");
        return;
    }
    let (m1, m2, m3, other) = (recipient(), recipient(), recipient(), recipient());
    let mut k = Klavo::new();
    for (name, age) in [("m1", &m1), ("m2", &m2), ("m3", &m3)] {
        k.add_machine(Machine {
            name: name.into(),
            age: age.clone(),
        })
        .unwrap();
    }
    k.add_group(Group {
        name: "staging".into(),
        paths: vec!["secrets/staging/**".into()],
        members: vec!["m1".into(), "m2".into()],
    })
    .unwrap();
    k.add_group(Group {
        name: "ops".into(),
        paths: vec!["deploy/*.yaml".into()],
        members: vec!["m3".into()],
    })
    .unwrap();

    let dir = std::env::temp_dir().join(format!("klavo-live-config-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["secrets/staging/deep", "deploy/sub", "other"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    let start = format!("# everything else\ncreation_rules:\n  - age: {other}\n");
    let config = SopsYaml::parse(&start).unwrap().with_klavo(&k).unwrap();
    std::fs::write(dir.join(".sops.yaml"), &config).unwrap();
    let files = [
        ("secrets/staging/a.yaml", vec![&m1, &m2]),
        ("secrets/staging/deep/b.yaml", vec![&m1, &m2]),
        ("deploy/c.yaml", vec![&m3]),
        ("deploy/sub/e.yaml", vec![&other]),
        ("other/d.yaml", vec![&other]),
    ];
    for (file, expected) in files {
        std::fs::write(dir.join(file), "password: hunter2\n").unwrap();
        let expected: BTreeSet<String> = expected.into_iter().cloned().collect();
        assert_eq!(
            sops_recipients(&dir, file),
            expected,
            "{file}\n--- .sops.yaml ---\n{config}"
        );
    }
}
