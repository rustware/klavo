//! Fixtures shared by the full-screen view's tests.

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use klavo::cli::tui::app::Input;
use klavo::config::{Group, Klavo, Machine, Person};
use klavo::files::{FileState, SecretFile};
use klavo::key::Salt;
use klavo::ops::Status;
use klavo::sops::format::Format;

pub fn person(name: &str) -> Person {
    Person {
        salt: Some(Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap()),
        name: name.into(),
        ssh: format!("ssh-ed25519 AAAA{name}"),
        age: format!("age1{name}"),
        proof: None,
    }
}

pub fn file(path: &str, group: &str, state: FileState) -> SecretFile {
    SecretFile {
        path: path.into(),
        format: Format::Yaml,
        group: Some(group.into()),
        owner: None,
        recipients: Vec::new(),
        state,
    }
}

pub fn status_with(people: &[&str], files: Vec<SecretFile>) -> Status {
    Status {
        me: None,
        machine: false,
        klavo: Klavo {
            version: 1,
            people: people.iter().map(|n| person(n)).collect(),
            machines: vec![Machine {
                name: "ci".into(),
                age: "age1ci".into(),
            }],
            groups: vec![
                Group {
                    name: "default".into(),
                    paths: vec!["secrets/*".into()],
                    members: vec!["ana".into(), "bob".into()],
                },
                Group {
                    name: "production".into(),
                    paths: vec!["prod/*".into()],
                    members: vec!["bob".into(), "ci".into()],
                },
            ],
            personal: Vec::new(),
        },
        unproven: Vec::new(),
        unmanaged_rules: 0,
        edited_rules: Vec::new(),
        kubernetes: Vec::new(),
        files,
        var_changes: None,
    }
}

pub fn two_files() -> Vec<SecretFile> {
    vec![
        file("secrets/a.yaml", "default", FileState::UpToDate),
        file(
            "secrets/b.yaml",
            "production",
            FileState::NeedsSync {
                rules_differ: false,
            },
        ),
    ]
}

/// A key press that came `ms` after the one before.
pub fn press(code: KeyCode, ms: u64) -> Input {
    Input::Key {
        event: KeyEvent::new(code, KeyModifiers::NONE),
        gap: Duration::from_millis(ms),
    }
}

pub fn key(c: char) -> Input {
    press(KeyCode::Char(c), 200)
}

pub fn code(code: KeyCode) -> Input {
    press(code, 200)
}
