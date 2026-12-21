mod common;

use common::tui::{code, file, key, status_with, two_files};
use crossterm::event::KeyCode;
use klavo::cli::tui::app::{App, Loaded};
use klavo::cli::tui::view::{MIN_HEIGHT, MIN_WIDTH, draw};
use klavo::config::Group;
use klavo::files::FileState;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

fn app() -> App {
    App::new(
        "repo".into(),
        "ana (ssh-ed25519 SHA256:x)".into(),
        Loaded::Ready(status_with(&["ana", "bob"], two_files())),
        false,
    )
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

/// The line under the one that holds `needle`.
fn line_after<'a>(lines: &'a [String], needle: &str) -> &'a str {
    let i = lines
        .iter()
        .position(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no line with {needle:?} in:\n{}", lines.join("\n")));
    &lines[i + 1]
}

/// The members pane's part of a line: up to where the secrets pane begins.
fn members_part(line: &str) -> &str {
    let end = line.find("││").unwrap_or(line.len());
    &line[..end]
}

#[test]
fn members_list_their_groups_under_their_name() {
    let lines = render(&app(), 100, 30);
    assert!(line_with(&lines, "bob  ").contains("person"));
    assert!(line_with(&lines, "ci  ").contains("machine"));
    let groups = |name: &str| members_part(line_after(&lines, name)).to_string();
    assert!(
        groups("bob  ").contains("  default, production"),
        "{lines:#?}"
    );
    assert!(groups("ana  ").contains("  default "), "{lines:#?}");
    assert!(!groups("ana  ").contains("production"), "{lines:#?}");
    assert!(groups("ci  ").contains("  production"), "{lines:#?}");
    // No column per group any more.
    assert!(!line_with(&lines, "Name").contains("default"));
}

#[test]
fn members_without_groups_say_so() {
    let mut s = status_with(&["ana", "eve"], two_files());
    s.klavo.groups[0].members.retain(|m| m != "eve");
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    let lines = render(&a, 100, 30);
    assert!(
        line_after(&lines, "eve  ").contains("  no groups"),
        "{lines:#?}"
    );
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
        "t   kubernetes: klavo group edit --kubernetes / --no-kubernetes",
        "p   personal folders: klavo personal",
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
fn groups_that_dont_fit_are_counted() {
    let mut s = status_with(&["ana", "bob"], two_files());
    for i in 0..6 {
        s.klavo.groups.push(Group {
            name: format!("team-{i}"),
            paths: vec![format!("team{i}/*")],
            members: vec!["bob".into()],
        });
    }
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    let lines = render(&a, 80, 24);
    let bob = members_part(line_after(&lines, "bob  ")).to_string();
    assert!(bob.contains("  default, production"), "{bob}");
    let shown = bob.matches(", ").count() + 1;
    assert!(bob.contains(&format!("(+{})", 8 - shown)), "{bob}");
    assert!(!bob.contains('…'), "{bob}");
    // Nothing spills into the secrets pane.
    assert_eq!(line_after(&lines, "bob  ").chars().count(), 80);
}

#[test]
fn a_group_too_long_for_the_line_is_cut() {
    let mut s = status_with(&["ana"], two_files());
    s.klavo.groups[0].name = "x".repeat(80);
    s.klavo.groups[1].members.push("ana".into());
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    let lines = render(&a, 80, 24);
    let ana = members_part(line_after(&lines, "ana  ")).to_string();
    assert!(
        ana.contains("xxx…(+1)") || ana.contains("xxx… (+1)"),
        "{ana}"
    );
}

#[test]
fn wide_windows_show_every_group() {
    let lines = render(&three_group_app(), 160, 30);
    let bob = line_after(&lines, "bob  ");
    assert!(bob.contains("default, production, staging"), "{bob}");
    assert!(!lines.join("\n").contains("(+"));
}

fn me(name: &str) -> klavo::unlock::Me {
    klavo::unlock::Me {
        name: Some(name.into()),
        key: klavo::key::FoundKey {
            agent: 0,
            key: klavo::agent::AgentKey {
                blob: Vec::new(),
                comment: String::new(),
            },
        },
    }
}

fn personal_file(path: &str, owner: &str) -> klavo::files::SecretFile {
    let mut f = file(path, "default", FileState::UpToDate);
    f.group = None;
    f.owner = Some(owner.into());
    f
}

#[test]
fn personal_files_show_their_owner() {
    let mut files = two_files();
    files.push(personal_file("secrets/personal/bob/cert.yaml", "bob"));
    let mut s = status_with(&["ana", "bob"], files);
    s.klavo.personal = vec!["secrets/personal/{name}/**".into()];
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    let lines = render(&a, 140, 30);
    let row = line_with(&lines, "secrets/personal/bob/cert.yaml");
    assert!(row.contains("bob only"), "{row}");
    // Without knowing who you are, there is no folder of yours to show.
    assert!(!lines.join("\n").contains("Your folder"));
}

#[test]
fn your_personal_folder_is_shown_even_before_it_exists() {
    let mut s = status_with(&["ana", "bob"], two_files());
    s.klavo.personal = vec!["secrets/personal/{name}/**".into()];
    s.me = Some(me("ana"));
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s.clone()), false);
    let t = text(&a, 140, 30);
    assert!(
        t.contains("Your folder: secrets/personal/ana/** (empty: press c to create a file there)"),
        "{t}"
    );

    s.files
        .push(personal_file("secrets/personal/ana/cert.yaml", "ana"));
    s.files
        .push(personal_file("secrets/personal/bob/cert.yaml", "bob"));
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s.clone()), false);
    let t = text(&a, 140, 30);
    assert!(
        t.contains("Your folder: secrets/personal/ana/** (1 file)"),
        "{t}"
    );

    // Without personal folders, nothing is said.
    s.klavo.personal.clear();
    let a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    assert!(!text(&a, 140, 30).contains("Your folder"));
}

#[test]
fn many_members_scroll_two_lines_each() {
    let names: Vec<String> = (0..30).map(|i| format!("p{i:02}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let s = status_with(&refs, two_files());
    let mut a = App::new("r".into(), "y".into(), Loaded::Ready(s), false);
    for _ in 0..29 {
        a.key(code(KeyCode::Down));
    }
    let t = text(&a, 80, 20);
    assert!(t.contains("p29"), "{t}");
    assert!(!t.contains("p00"), "{t}");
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
