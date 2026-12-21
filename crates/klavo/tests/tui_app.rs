mod common;

use std::time::Duration;

use common::tui::{code, file, key, press, status_with, two_files};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use klavo::cli::tui::app::{App, Dialog, Focus, Input, Loaded, Request};
use klavo::files::FileState;

fn app() -> App {
    App::new(
        "repo".into(),
        "ana".into(),
        Loaded::Ready(status_with(&["ana", "bob"], two_files())),
        false,
    )
}

fn fast(code: KeyCode) -> Input {
    press(code, 1)
}

fn type_all(app: &mut App, text: &str) {
    for c in text.chars() {
        assert!(app.key(key(c)).is_none());
    }
}

fn cmds(list: &[&[&str]]) -> Option<Request> {
    Some(Request::Commands(
        list.iter()
            .map(|a| a.iter().map(|s| s.to_string()).collect())
            .collect(),
    ))
}

#[test]
fn quit_reload_sync_whoami() {
    let mut a = app();
    assert_eq!(a.key(key('q')), Some(Request::Quit));
    let ctrl_c = Input::Key {
        event: KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
        gap: Duration::from_millis(200),
    };
    assert_eq!(a.key(ctrl_c), Some(Request::Quit));
    assert_eq!(a.key(key('r')), Some(Request::Reload));
    assert_eq!(a.key(key('s')), cmds(&[&["sync"]]));
    assert_eq!(a.key(key('w')), cmds(&[&["whoami"]]));
}

#[test]
fn tab_and_arrows_move_the_selection() {
    let mut a = app();
    assert!(matches!(a.focus(), Focus::Members));
    a.key(code(KeyCode::Tab));
    assert!(matches!(a.focus(), Focus::Files));
    a.key(code(KeyCode::Down));
    assert_eq!(a.selected(), 1);
    a.key(code(KeyCode::Down));
    assert_eq!(a.selected(), 1);
    a.key(code(KeyCode::Tab));
    assert!(matches!(a.focus(), Focus::Members));
    assert_eq!(a.selected(), 0);
    a.key(key('j'));
    a.key(key('j'));
    a.key(key('j'));
    assert_eq!(a.selected(), 2);
    a.key(key('k'));
    assert_eq!(a.selected(), 1);
}

#[test]
fn rows_describe_people_machines_and_files() {
    let a = app();
    assert_eq!(a.groups(), ["default", "production"]);
    let rows = a.members();
    let names: Vec<_> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["ana", "bob", "ci"]);
    assert_eq!(rows[1].groups, [true, true]);
    assert_eq!(rows[2].groups, [false, true]);
    assert!(!rows[0].machine && rows[2].machine);
    let files = a.files();
    assert_eq!(files[0].state, "up to date");
    assert!(!files[0].attention && files[1].attention);
    assert_eq!(a.attention(), 1);
}

#[test]
fn edit_selected_file() {
    let mut a = app();
    a.key(code(KeyCode::Tab));
    a.key(code(KeyCode::Down));
    assert_eq!(a.key(key('e')), cmds(&[&["edit", "--", "secrets/b.yaml"]]));
}

#[test]
fn edit_without_a_file_explains() {
    let mut a = App::new(
        "repo".into(),
        "ana".into(),
        Loaded::Ready(status_with(&["ana"], Vec::new())),
        false,
    );
    assert_eq!(a.key(key('e')), None);
    match a.dialog() {
        Some(Dialog::Message(m)) => assert!(m.contains("press c to create one")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn create_file_asks_for_a_path() {
    let mut a = app();
    assert_eq!(a.key(key('c')), None);
    type_all(&mut a, "secrets/new.yaml");
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["edit", "--", "secrets/new.yaml"]])
    );
    assert!(a.dialog().is_none());
}

#[test]
fn add_takes_a_pasted_line_then_groups() {
    let mut a = app();
    a.key(key('a'));
    match a.dialog() {
        Some(Dialog::Text { title, .. }) => {
            assert_eq!(title, "Paste the line `klavo whoami` printed for them")
        }
        other => panic!("{other:?}"),
    }
    a.key(Input::Paste("ana ssh-ed25519 AAAA age1x\n".into()));
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    assert!(matches!(a.dialog(), Some(Dialog::Checklist { .. })));
    a.key(code(KeyCode::Down));
    a.key(key(' '));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&[
            "add",
            "-g",
            "production",
            "--",
            "ana ssh-ed25519 AAAA age1x"
        ]])
    );
}

#[test]
fn ticked_groups_become_one_grant() {
    // ci is in production only.
    let mut a = app();
    a.key(code(KeyCode::Down));
    a.key(code(KeyCode::Down));
    a.key(key('g'));
    a.key(key(' '));
    a.key(code(KeyCode::Down));
    a.key(code(KeyCode::Down));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["grant", "--", "ci", "default"]])
    );
}

#[test]
fn unticked_groups_become_one_revoke() {
    // bob is in both groups.
    let mut a = app();
    a.key(code(KeyCode::Down));
    a.key(key('g'));
    a.key(key(' '));
    a.key(code(KeyCode::Down));
    a.key(key(' '));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["revoke", "--", "bob", "default", "production"]])
    );
}

#[test]
fn adding_and_removing_groups_at_once_explains() {
    let mut a = app();
    a.key(key('g'));
    a.key(key(' '));
    a.key(code(KeyCode::Down));
    a.key(key(' '));
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    match a.dialog() {
        Some(Dialog::Message(m)) => {
            assert!(m.contains("separate steps"), "{m}");
            assert!(m.contains("pull request"), "{m}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn unchanged_groups_ask_nothing() {
    let mut a = app();
    a.key(key('g'));
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    assert!(a.dialog().is_none());
}

#[test]
fn remove_needs_a_typed_y() {
    let mut a = app();
    a.key(code(KeyCode::Down));
    a.key(key('d'));
    match a.dialog() {
        Some(Dialog::Confirm { text, .. }) => {
            assert!(text.contains("Remove bob"), "{text}");
            assert!(
                text.contains("commits the change on a new branch and pushes it"),
                "{text}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(a.key(Input::Paste("y\n".into())), None);
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    assert!(matches!(a.dialog(), Some(Dialog::Message(_))));
    a.key(code(KeyCode::Esc));

    a.key(key('d'));
    a.key(key('y'));
    assert_eq!(a.key(fast(KeyCode::Enter)), None);
    assert!(matches!(a.dialog(), Some(Dialog::Message(_))));
    a.key(code(KeyCode::Esc));

    a.key(key('d'));
    a.key(key('y'));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["remove", "--", "bob"]])
    );
}

#[test]
fn remove_echoes_the_answer_and_says_when_nothing_was_removed() {
    let mut a = app();
    a.key(code(KeyCode::Down));
    a.key(key('d'));
    type_all(&mut a, "yez");
    a.key(code(KeyCode::Backspace));
    a.key(key('s'));
    match a.dialog() {
        Some(Dialog::Confirm { typed, .. }) => assert_eq!(typed, "yes"),
        other => panic!("{other:?}"),
    }
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    match a.dialog() {
        Some(Dialog::Message(m)) => assert!(m.contains("Not removed"), "{m}"),
        other => panic!("{other:?}"),
    }
    // Esc cancels without a word.
    a.key(code(KeyCode::Esc));
    a.key(key('d'));
    a.key(code(KeyCode::Esc));
    assert!(a.dialog().is_none());
}

#[test]
fn set_collects_name_then_value_with_dots() {
    let mut a = app();
    a.key(code(KeyCode::Tab));
    a.key(key('v'));
    type_all(&mut a, "API_TOKEN");
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    match a.dialog() {
        Some(Dialog::Secret { label, len }) => {
            assert_eq!(label, "Value for API_TOKEN");
            assert_eq!(*len, 0);
        }
        other => panic!("{other:?}"),
    }
    type_all(&mut a, "s3cr");
    assert!(matches!(a.dialog(), Some(Dialog::Secret { len: 4, .. })));
    let request = a.key(code(KeyCode::Enter)).unwrap();
    assert!(!format!("{request:?}").contains("s3cr"));
    match request {
        Request::Set { path, name, value } => {
            assert_eq!(path, "secrets/a.yaml");
            assert_eq!(name, "API_TOKEN");
            assert_eq!(value.as_str(), "s3cr");
        }
        other => panic!("{other:?}"),
    }
    assert!(a.dialog().is_none());
}

#[test]
fn new_group_takes_name_and_patterns() {
    let mut a = app();
    a.key(key('n'));
    type_all(&mut a, "staging");
    a.key(code(KeyCode::Enter));
    type_all(&mut a, "secrets/staging/** 'odd dir/*'");
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    match a.dialog() {
        Some(Dialog::Checklist { items, .. }) => {
            assert_eq!(items.len(), 1);
            assert!(items[0].0.contains("Kubernetes"), "{items:?}");
            assert!(!items[0].1);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&[
            "group",
            "add",
            "--",
            "staging",
            "secrets/staging/**",
            "odd dir/*"
        ]])
    );
}

#[test]
fn new_group_can_hold_kubernetes_secrets() {
    let mut a = app();
    a.key(key('n'));
    type_all(&mut a, "k8s");
    a.key(code(KeyCode::Enter));
    type_all(&mut a, "deploy/*.yaml");
    a.key(code(KeyCode::Enter));
    a.key(key(' '));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["group", "add", "--kubernetes", "--", "k8s", "deploy/*.yaml"]])
    );
}

#[test]
fn kubernetes_changes_one_group_at_a_time() {
    let mut s = status_with(&["ana", "bob"], two_files());
    s.kubernetes = vec!["production".into()];
    let fresh = || App::new("r".into(), "ana".into(), Loaded::Ready(s.clone()), false);

    let mut a = fresh();
    a.key(key('t'));
    match a.dialog() {
        Some(Dialog::Checklist { items, .. }) => assert_eq!(
            items,
            &[
                ("default".to_string(), false),
                ("production".to_string(), true)
            ]
        ),
        other => panic!("{other:?}"),
    }
    a.key(key(' '));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["group", "edit", "--kubernetes", "--", "default"]])
    );

    let mut a = fresh();
    a.key(key('t'));
    a.key(code(KeyCode::Down));
    a.key(key(' '));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["group", "edit", "--no-kubernetes", "--", "production"]])
    );

    let mut a = fresh();
    a.key(key('t'));
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    assert!(a.dialog().is_none());

    let mut a = fresh();
    a.key(key('t'));
    a.key(key(' '));
    a.key(code(KeyCode::Down));
    a.key(key(' '));
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    match a.dialog() {
        Some(Dialog::Message(m)) => assert!(m.contains("one group at a time"), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn personal_folders_take_patterns() {
    let mut a = app();
    a.key(key('p'));
    match a.dialog() {
        Some(Dialog::Text { title, .. }) => assert!(title.contains("{name}"), "{title}"),
        other => panic!("{other:?}"),
    }
    type_all(&mut a, "secrets/personal/{name}/**");
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["personal", "--", "secrets/personal/{name}/**"]])
    );

    let mut s = status_with(&["ana"], two_files());
    s.klavo.personal = vec!["home/{name}/*".into()];
    let mut a = App::new("r".into(), "ana".into(), Loaded::Ready(s), false);
    a.key(key('p'));
    match a.dialog() {
        Some(Dialog::Text { title, .. }) => {
            assert!(title.contains("now home/{name}/*"), "{title}");
            assert!(title.contains("--off"), "{title}");
        }
        other => panic!("{other:?}"),
    }
    type_all(&mut a, "'");
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    assert!(matches!(a.dialog(), Some(Dialog::Message(_))));
}

#[test]
fn files_know_their_owner() {
    let mut files = two_files();
    let mut f = file("home/ana/cert.yaml", "default", FileState::UpToDate);
    f.group = None;
    f.owner = Some("ana".into());
    files.push(f);
    let a = App::new(
        "r".into(),
        "ana".into(),
        Loaded::Ready(status_with(&["ana"], files)),
        false,
    );
    let rows = a.files();
    assert_eq!(rows[2].owner.as_deref(), Some("ana"));
    assert_eq!(rows[2].group, None);
    assert_eq!(rows[0].owner, None);
}

#[test]
fn new_group_with_unbalanced_quotes_explains() {
    let mut a = app();
    a.key(key('n'));
    type_all(&mut a, "staging");
    a.key(code(KeyCode::Enter));
    type_all(&mut a, "'oops");
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    assert!(matches!(a.dialog(), Some(Dialog::Message(_))));
}

#[test]
fn onboard_with_and_without_groups() {
    let mut a = app();
    a.key(key('o'));
    assert_eq!(a.key(code(KeyCode::Enter)), cmds(&[&["onboard"]]));
    a.key(key('o'));
    a.key(code(KeyCode::Down));
    a.key(key(' '));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["onboard", "-g", "production"]])
    );
}

#[test]
fn escape_closes_every_dialog() {
    for c in ['a', 'c', 'v', 'n', 'g', 'd', 'o', 't', 'p', '?'] {
        let mut a = app();
        assert_eq!(a.key(key(c)), None, "{c}");
        assert!(a.dialog().is_some(), "{c}");
        assert_eq!(a.key(code(KeyCode::Esc)), None, "{c}");
        assert!(a.dialog().is_none(), "{c}");
    }
}

#[test]
fn names_starting_with_a_dash_stay_values() {
    let mut a = App::new(
        "repo".into(),
        "ana".into(),
        Loaded::Ready(status_with(&["-x"], two_files())),
        false,
    );
    a.key(key('d'));
    a.key(key('y'));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["remove", "--", "-x"]])
    );
}

#[test]
fn no_sops_yaml_offers_init() {
    let mut a = App::new("repo".into(), "ana".into(), Loaded::NoSopsYaml, false);
    assert_eq!(a.key(key('s')), None);
    assert!(a.dialog().is_none());
    assert_eq!(a.key(key('i')), cmds(&[&["init"]]));
    a.key(key('?'));
    assert!(matches!(a.dialog(), Some(Dialog::Help)));
    a.key(code(KeyCode::Esc));
    assert_eq!(a.key(key('q')), Some(Request::Quit));
}

#[test]
fn reload_keeps_the_selection() {
    let mut a = app();
    a.key(code(KeyCode::Tab));
    a.key(code(KeyCode::Down));
    let mut files = vec![file("secrets/0.yaml", "default", FileState::UpToDate)];
    files.extend(two_files());
    a.reload(
        "ana".into(),
        Loaded::Ready(status_with(&["ana", "bob"], files)),
    );
    assert_eq!(a.files()[a.selected()].path, "secrets/b.yaml");
}

#[test]
fn text_input_is_cleaned() {
    let mut a = app();
    a.key(key('c'));
    a.key(Input::Paste("a\x1b[2Jb\nc".into()));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["edit", "--", "a[2Jbc"]])
    );
}

#[test]
fn text_is_capped_and_empty_submit_closes() {
    let mut a = app();
    a.key(key('c'));
    a.key(Input::Paste("x".repeat(5000)));
    match a.dialog() {
        Some(Dialog::Text { value, .. }) => assert_eq!(value.chars().count(), 4096),
        other => panic!("{other:?}"),
    }
    a.key(Input::Resize);
    a.key(code(KeyCode::Esc));
    a.key(key('c'));
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    assert!(a.dialog().is_none());
}

#[test]
fn pasted_keys_never_act() {
    // A `whoami` line pasted by a terminal without bracketed paste arrives
    // as keys a millisecond apart, `o` and the spaces included.
    let mut a = app();
    for c in "bob ssh-ed25519 AAAA age1x".chars() {
        assert_eq!(a.key(fast(KeyCode::Char(c))), None, "{c}");
    }
    assert_eq!(a.key(fast(KeyCode::Enter)), None);
    assert!(a.dialog().is_none(), "{:?}", a.dialog());

    // A typed `g`, then a burst: the checklist stays as it was.
    let mut a = app();
    a.key(key('g'));
    assert_eq!(a.key(fast(KeyCode::Char(' '))), None);
    assert_eq!(a.key(fast(KeyCode::Enter)), None);
    match a.dialog() {
        Some(Dialog::Checklist { items, .. }) => {
            assert!(items[0].1 && !items[1].1, "{items:?}")
        }
        other => panic!("{other:?}"),
    }

    // A typed `o`, then a burst; a typed Enter still accepts.
    let mut a = app();
    a.key(key('o'));
    assert_eq!(a.key(fast(KeyCode::Char(' '))), None);
    assert_eq!(a.key(fast(KeyCode::Enter)), None);
    assert!(matches!(a.dialog(), Some(Dialog::Checklist { .. })));
    assert_eq!(a.key(code(KeyCode::Enter)), cmds(&[&["onboard"]]));
}

#[test]
fn burst_text_is_kept_but_its_enter_waits() {
    let line = "bob ssh-ed25519 AAAA age1x";
    let mut a = app();
    a.key(key('a'));
    for c in line.chars() {
        assert_eq!(a.key(fast(KeyCode::Char(c))), None);
    }
    assert_eq!(a.key(fast(KeyCode::Enter)), None);
    match a.dialog() {
        Some(Dialog::Text { value, .. }) => assert_eq!(value, line),
        other => panic!("{other:?}"),
    }
    assert_eq!(a.key(code(KeyCode::Enter)), None);
    assert!(matches!(a.dialog(), Some(Dialog::Checklist { .. })));

    let mut a = app();
    a.key(key('c'));
    for c in "secrets/x.yaml".chars() {
        a.key(fast(KeyCode::Char(c)));
    }
    assert_eq!(a.key(fast(KeyCode::Enter)), None);
    assert!(matches!(a.dialog(), Some(Dialog::Text { .. })));
    assert_eq!(
        a.key(code(KeyCode::Enter)),
        cmds(&[&["edit", "--", "secrets/x.yaml"]])
    );
}

#[test]
fn a_sops_yaml_without_klavo_offers_init() {
    use klavo::Error;
    assert!(matches!(
        Loaded::from_error(&Error::NoKlavoSection),
        Loaded::NoKlavoSection
    ));
    assert!(matches!(
        Loaded::from_error(&Error::NoSopsYaml),
        Loaded::NoSopsYaml
    ));
    assert!(matches!(
        Loaded::from_error(&Error::Cancelled),
        Loaded::Failed(_)
    ));
    let mut a = App::new("repo".into(), "ana".into(), Loaded::NoKlavoSection, false);
    assert_eq!(a.key(key('s')), None);
    assert_eq!(a.key(key('i')), cmds(&[&["init"]]));
    assert_eq!(a.key(key('q')), Some(Request::Quit));
}
