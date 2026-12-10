#![allow(dead_code)]

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use klavo::cli::tui::app::{App, Input, Loaded};
use klavo::cli::tui::view::{MIN_HEIGHT, MIN_WIDTH, draw};
use klavo::config::{Group, Klavo, Machine, Person};
use klavo::files::{FileState, SecretFile};
use klavo::key::Salt;
use klavo::ops::Status;
use klavo::sops::format::Format;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

fn person(name: &str) -> Person {
    Person {
        salt: Some(Salt::parse("AAECAwQFBgcICQoLDA0ODw").unwrap()),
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
    let needs_sync = FileState::NeedsSync {
        rules_differ: false,
    };
    let many = status_with(
        &["ana"],
        vec![
            file("a", "default", FileState::Plaintext),
            file("b", "default", needs_sync),
        ],
    );
    let a = App::new("r".into(), "y".into(), Loaded::Ready(many), false);
    assert!(text(&a, 100, 30).contains("2 files need attention: press s to sync"));
    // `sync` refuses a file that isn't encrypted: it isn't offered.
    let plain = status_with(
        &["ana"],
        vec![
            file("a", "default", FileState::Plaintext),
            file("b", "default", FileState::Plaintext),
        ],
    );
    let a = App::new("r".into(), "y".into(), Loaded::Ready(plain), false);
    let line = render(&a, 100, 30)[2].clone();
    assert!(line.starts_with("2 files need attention "), "{line}");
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
    let t = lines.join("\n");
    assert!(t.contains("Klavo · re\\u{1B}po"), "{t}");
    assert!(t.contains("ev\\u{1B}[31mil"), "{t}");
    assert!(!t.contains('\x1b'));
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
    let t = text(&a, 100, 30);
    for want in [
        "o   onboard: klavo onboard",
        "w   whoami: klavo whoami",
        "a   add: klavo add",
        "g   groups: klavo grant / klavo revoke",
        "d   remove: klavo remove",
        "s   sync: klavo sync",
        "e   edit: klavo edit",
        "c   create: klavo edit",
        "v   set: klavo set",
        "n   new group: klavo group add",
        "r   reload: ",
        "q   quit",
    ] {
        assert!(t.contains(want), "no help line {want:?}:\n{t}");
    }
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

fn three_group_app() -> App {
    let mut s = status_with(&["ana", "bob"], two_files());
    s.klavo.groups.push(Group {
        name: "staging".into(),
        paths: vec!["stg/*".into()],
        members: vec!["bob".into()],
    });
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
    App::new("repo".into(), "ana".into(), Loaded::Ready(s), false)
}

#[test]
fn names_survive_a_small_window_with_many_groups() {
    let lines = render(&three_group_app(), 80, 24);
    let t = lines.join("\n");
    assert!(t.contains("ana (you)"), "{t}");
    assert!(t.contains("bob"), "{t}");
    assert!(t.contains("ci "), "{t}");
    // The members pane ends where the secrets pane begins: nothing spills.
    let row = line_with(&lines, "ana (you)");
    let split = row.find("││").unwrap_or_else(|| panic!("{t}"));
    assert!(row[..split].contains("person"), "{t}");
    assert_eq!(row.chars().count(), 80);
}

#[test]
fn both_selections_are_marked() {
    use ratatui::style::Modifier;
    let mut a = app();
    assert_eq!((a.member_selected(), a.file_selected()), (Some(0), Some(0)));
    a.key(code(KeyCode::Down));
    a.key(code(KeyCode::Tab));
    assert_eq!((a.member_selected(), a.file_selected()), (Some(1), Some(0)));
    let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
    term.draw(|f| draw(f, &a)).unwrap();
    let buf = term.backend().buffer();
    let find = |word: &str| {
        (0..30u16)
            .flat_map(|y| (0..100u16).map(move |x| (x, y)))
            .find(|&(x, y)| {
                let s: String = (x..x + word.len() as u16)
                    .filter(|x| *x < 100)
                    .map(|x| buf[(x, y)].symbol())
                    .collect();
                s == word
            })
            .unwrap()
    };
    let bob = find("bob");
    assert!(buf[bob].modifier.contains(Modifier::UNDERLINED));
    let ana = find("ana");
    assert!(!buf[ana].modifier.contains(Modifier::UNDERLINED));
    let file = find("secrets/a.yaml");
    assert!(buf[file].modifier.contains(Modifier::REVERSED));
    let t = text(&a, 100, 30);
    assert!(t.contains("▸ Secrets") && !t.contains("▸ People"), "{t}");
    let empty = App::new(
        "r".into(),
        "y".into(),
        Loaded::Ready(status_with(&[], Vec::new())),
        false,
    );
    assert_eq!(empty.file_selected(), None);
    assert_eq!(empty.member_selected(), Some(0)); // the machine `ci`
}

#[test]
fn groups_that_dont_fit_are_announced() {
    let lines = render(&three_group_app(), 80, 24);
    let t = lines.join("\n");
    assert!(t.contains("1 more group: press g"), "{t}");
}

#[test]
fn wide_windows_show_whole_group_names() {
    let lines = render(&three_group_app(), 160, 30);
    let head = line_with(&lines, "Name");
    for g in ["default", "production", "staging"] {
        assert!(head.contains(g), "{head}");
    }
    assert!(!head.contains('…'), "{head}");
    assert_eq!(line_with(&lines, "bob  ").matches('✓').count(), 3);
    assert!(!lines.join("\n").contains("more group"));
}

#[test]
fn states_are_shown_whole_when_there_is_room() {
    let s = status_with(
        &["ana"],
        vec![file(
            "secrets/a.yaml",
            "default",
            FileState::UnknownRecipients {
                keys: vec!["age1x".into()],
            },
        )],
    );
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    let t = text(&a, 160, 30);
    assert!(t.contains("has recipients Klavo doesn't know"), "{t}");
    assert!(t.contains("secrets/a.yaml"), "{t}");
}

#[test]
fn people_who_need_to_onboard_are_named() {
    let mut s = status_with(
        &["ana", "bob"],
        vec![file("secrets/a.yaml", "default", FileState::UpToDate)],
    );
    s.unproven = vec!["b\x1bob".into()];
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    let lines = render(&a, 120, 30);
    let line = &lines[2];
    assert!(!line.contains("Everything is up to date."), "{line}");
    assert!(line.contains("b\\u{1B}ob"), "{line}");
    assert!(line.contains("klavo onboard"), "{line}");
    assert!(!line.contains("press s"), "{line}");

    // `sync` refuses until they have onboarded.
    let mut s = status_with(&["ana", "bob"], two_files());
    s.unproven = vec!["bob".into(), "ana".into()];
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    let line = render(&a, 160, 30)[2].clone();
    assert!(
        line.starts_with(
            "bob, ana need to run klavo onboard; 1 file needs attention: press s to sync once they have"
        ),
        "{line}"
    );
}

#[test]
fn sync_is_offered_only_for_what_it_fixes() {
    let unreadable = FileState::Unreadable {
        reason: "bad".into(),
    };
    let s = status_with(
        &["ana"],
        vec![file("secrets/a.yaml", "default", unreadable)],
    );
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    let line = render(&a, 120, 30)[2].clone();
    assert!(line.contains("1 file needs attention"), "{line}");
    assert!(!line.contains("press s to sync"), "{line}");
}

#[test]
fn a_sops_yaml_without_klavo_offers_init_on_screen() {
    let a = App::new("r".into(), "y".into(), Loaded::NoKlavoSection, false);
    let t = text(&a, 120, 20);
    assert!(
        t.contains("This .sops.yaml isn't set up for Klavo yet. Press i to set up Klavo here (klavo init), or q to quit."),
        "{t}"
    );
    assert!(t.contains("i init"), "{t}");
}

#[test]
fn removal_dialog_shows_what_is_typed() {
    let mut a = app();
    a.key(key('d'));
    type_all(&mut a, "ye");
    let t = text(&a, 100, 30);
    assert!(t.contains("pushes it"), "{t}");
    assert!(t.contains("> ye"), "{t}");
}
