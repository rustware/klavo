#![allow(dead_code)]

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use klavo::cli::tui::app::{App, Input, Loaded};
use klavo::cli::tui::view::{MIN_HEIGHT, MIN_WIDTH, draw};
use klavo::config::{Group, Klavo, Machine, Person};
use klavo::files::{FileState, SecretFile};
use klavo::ops::Status;
use klavo_sops::Format;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

fn person(name: &str) -> Person {
    Person {
        name: name.into(),
        ssh: format!("ssh-ed25519 AAAA{name}"),
        age: format!("age1{name}"),
        proof: None,
    }
}

fn file(path: &str, group: &str, state: FileState) -> SecretFile {
    SecretFile {
        path: path.into(),
        format: Format::Yaml,
        group: Some(group.into()),
        recipients: Vec::new(),
        state,
    }
}

fn status_with(people: &[&str], files: Vec<SecretFile>) -> Status {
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
        },
        unproven: Vec::new(),
        unmanaged_rules: 0,
        files,
    }
}

fn two_files() -> Vec<SecretFile> {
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

fn app() -> App {
    App::new(
        "repo".into(),
        "ana (ssh-ed25519 SHA256:x)".into(),
        Loaded::Ready(status_with(&["ana", "bob"], two_files())),
        false,
    )
}

fn press(code: KeyCode, ms: u64) -> Input {
    Input::Key {
        event: KeyEvent::new(code, KeyModifiers::NONE),
        gap: Duration::from_millis(ms),
    }
}

fn key(c: char) -> Input {
    press(KeyCode::Char(c), 200)
}

fn fast(code: KeyCode) -> Input {
    press(code, 1)
}

fn code(code: KeyCode) -> Input {
    press(code, 200)
}

fn type_all(app: &mut App, text: &str) {
    for c in text.chars() {
        assert!(app.key(key(c)).is_none());
    }
}

fn render(app: &App, w: u16, h: u16) -> Vec<String> {
    let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
    term.draw(|f| draw(f, app)).unwrap();
    let buf = term.backend().buffer();
    (0..h)
        .map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>())
        .collect()
}

fn text(app: &App, w: u16, h: u16) -> String {
    render(app, w, h).join("\n")
}

fn line_with<'a>(lines: &'a [String], needle: &str) -> &'a str {
    lines
        .iter()
        .find(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no line with {needle:?} in:\n{}", lines.join("\n")))
}

#[test]
fn header_shows_repo_you_and_attention() {
    let t = text(&app(), 100, 30);
    assert!(t.contains("Klavo · repo"), "{t}");
    assert!(t.contains("You: ana (ssh-ed25519 SHA256:x)"), "{t}");
    assert!(t.contains("1 file needs attention: press s to sync"), "{t}");
    let many = status_with(
        &["ana"],
        vec![
            file("a", "default", FileState::Plaintext),
            file("b", "default", FileState::Plaintext),
        ],
    );
    let a = App::new("r".into(), "y".into(), Loaded::Ready(many), false);
    assert!(text(&a, 100, 30).contains("2 files need attention: press s to sync"));
    let ok = status_with(&["ana"], Vec::new());
    let a = App::new("r".into(), "y".into(), Loaded::Ready(ok), false);
    assert!(text(&a, 100, 30).contains("Everything is up to date."));
}

#[test]
fn members_have_a_check_per_group() {
    let lines = render(&app(), 100, 30);
    assert_eq!(line_with(&lines, "bob  ").matches('✓').count(), 2);
    assert_eq!(line_with(&lines, "ana  ").matches('✓').count(), 1);
    assert!(line_with(&lines, "ci  ").contains("machine"));
    assert!(line_with(&lines, "bob  ").contains("person"));
}

#[test]
fn unproven_and_you_are_marked() {
    let mut s = status_with(&["ana", "bob"], two_files());
    s.unproven = vec!["bob".into()];
    s.me = Some(klavo::unlock::Me {
        name: Some("ana".into()),
        key: klavo::key::FoundKey {
            agent: 0,
            key: klavo::agent::AgentKey {
                blob: Vec::new(),
                comment: String::new(),
            },
        },
    });
    let t = text(
        &App::new("r".into(), "y".into(), Loaded::Ready(s), false),
        160,
        30,
    );
    assert!(t.contains("bob (needs onboard)"), "{t}");
    assert!(t.contains("ana (you)"), "{t}");
}

#[test]
fn files_show_group_and_state() {
    let t = text(&app(), 100, 30);
    assert!(t.contains("secrets/b.yaml"), "{t}");
    assert!(t.contains("production"), "{t}");
    assert!(t.contains("needs sync"), "{t}");
    assert!(
        t.contains("People & machines") && t.contains("Secrets"),
        "{t}"
    );
    assert!(
        t.contains("o onboard  w whoami  a add  g groups  d remove"),
        "{t}"
    );
}

#[test]
fn secret_dialog_shows_only_dots() {
    let mut a = app();
    a.key(key('v'));
    for c in "API_TOKEN".chars() {
        a.key(key(c));
    }
    a.key(code(KeyCode::Enter));
    for c in "s3cr".chars() {
        a.key(key(c));
    }
    let t = text(&a, 100, 30);
    assert!(t.contains("Value for API_TOKEN: ••••"), "{t}");
    assert!(!t.contains("s3cr"), "{t}");
}

#[test]
fn repo_text_is_cleaned_and_cut() {
    let long = "a".repeat(300);
    let s = status_with(
        &["ev\x1b[31mil"],
        vec![file(&long, "default", FileState::UpToDate)],
    );
    let a = App::new("re\x1bpo".into(), "y".into(), Loaded::Ready(s), true);
    let lines = render(&a, 100, 30);
    assert!(lines.iter().all(|l| !l.contains('\x1b')));
    let l = line_with(&lines, "aaaa");
    let after = l.trim_start_matches(|c| c != 'a').trim_start_matches('a');
    assert!(after.starts_with('…'), "{l}");
    assert!(l.trim_end().ends_with('│'), "{l}");
}

#[test]
fn too_small_says_so() {
    let say = "Make the window at least 60×12.";
    assert_eq!((MIN_WIDTH, MIN_HEIGHT), (60, 12));
    assert!(text(&app(), 59, 12).contains(say));
    assert!(text(&app(), 60, 11).contains(say));
    assert!(!text(&app(), 60, 12).contains(say));
}

#[test]
fn selection_stays_visible() {
    let files = (0..50)
        .map(|i| {
            file(
                &format!("secrets/f{i:02}.yaml"),
                "default",
                FileState::UpToDate,
            )
        })
        .collect();
    let s = status_with(&["ana"], files);
    let mut a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    a.key(code(KeyCode::Tab));
    for _ in 0..49 {
        a.key(code(KeyCode::Down));
    }
    let t = text(&a, 80, 15);
    assert!(t.contains("secrets/f49.yaml"), "{t}");
    assert!(!t.contains("secrets/f00.yaml"), "{t}");
}

#[test]
fn help_lists_every_key() {
    let mut a = app();
    a.key(key('?'));
    let lines = render(&a, 100, 30);
    for k in "owagdsecvnrq".chars() {
        assert!(
            lines.iter().any(|l| l.contains(&format!("{k}  "))),
            "no help for {k}:\n{}",
            lines.join("\n")
        );
    }
    assert!(line_with(&lines, "groups:").contains("klavo grant / klavo revoke"));
}

#[test]
fn no_color_draws_plain() {
    let mut a = app();
    a.key(key('?'));
    for (w, h) in [(100, 30), (60, 12)] {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| draw(f, &a)).unwrap();
        for cell in term.backend().buffer().content() {
            assert_eq!(cell.fg, Color::Reset);
            assert_eq!(cell.bg, Color::Reset);
        }
    }
}

#[test]
fn color_marks_states() {
    let a = App::new(
        "r".into(),
        "y".into(),
        Loaded::Ready(status_with(&["ana"], two_files())),
        true,
    );
    let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
    term.draw(|f| draw(f, &a)).unwrap();
    let colors: Vec<Color> = term
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.fg)
        .collect();
    assert!(colors.contains(&Color::Yellow));
    assert!(colors.contains(&Color::Green));
}

#[test]
fn no_sops_yaml_and_failed_screens() {
    let a = App::new("r".into(), "y".into(), Loaded::NoSopsYaml, false);
    let t = text(&a, 120, 20);
    assert!(
        t.contains("This repository has no .sops.yaml yet. Press i to set up Klavo here (klavo init), or q to quit."),
        "{t}"
    );
    let a = App::new(
        "r".into(),
        "y".into(),
        Loaded::Failed("Can't read it.\nWhy: \x1b[31mred\nFix it.".into()),
        false,
    );
    let t = text(&a, 120, 20);
    assert!(t.contains("Can't read it."), "{t}");
    assert!(t.contains("Fix it."), "{t}");
    assert!(!t.contains('\x1b'), "{t}");
    assert!(t.contains("Press r to try again, or q to quit."), "{t}");
}
