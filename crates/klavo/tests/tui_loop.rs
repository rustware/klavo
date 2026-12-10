use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use klavo::Error;
use klavo::cli::tui::app::{App, Input, Loaded, Request};
use klavo::cli::tui::screen::{Guard, Term, event_loop};
use klavo::config::{Group, Klavo, Machine, Person};
use klavo::files::{FileState, SecretFile};
use klavo::key::Salt;
use klavo::ops::Status;
use klavo::sops::format::Format;
use ratatui::Terminal;
use ratatui::backend::{Backend, ClearType, TestBackend, WindowSize};
use ratatui::buffer::Cell;
use ratatui::layout::{Position, Size};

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

fn status() -> Status {
    Status {
        me: None,
        machine: false,
        klavo: Klavo {
            version: 1,
            people: vec![person("ana"), person("bob")],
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
        files: vec![
            file("secrets/a.yaml", "default", FileState::UpToDate),
            file(
                "secrets/b.yaml",
                "production",
                FileState::NeedsSync {
                    rules_differ: false,
                },
            ),
        ],
    }
}

fn app() -> App {
    App::new("repo".into(), "ana".into(), Loaded::Ready(status()), false)
}

fn code(code: KeyCode) -> Input {
    Input::Key {
        event: KeyEvent::new(code, KeyModifiers::NONE),
        gap: Duration::from_millis(200),
    }
}

fn key(c: char) -> Input {
    code(KeyCode::Char(c))
}

/// A test backend the loop draws to while the test still reads it.
#[derive(Clone)]
struct Shared(Rc<RefCell<TestBackend>>);

impl Shared {
    fn new(w: u16, h: u16) -> Shared {
        Shared(Rc::new(RefCell::new(TestBackend::new(w, h))))
    }

    fn text(&self) -> String {
        let backend = self.0.borrow();
        let buffer = backend.buffer();
        let width = usize::from(buffer.area.width);
        buffer
            .content()
            .chunks(width)
            .map(|row| row.iter().map(Cell::symbol).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl Backend for Shared {
    type Error = <TestBackend as Backend>::Error;

    fn draw<'a, I>(&mut self, content: I) -> Result<(), Self::Error>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        self.0.borrow_mut().draw(content)
    }

    fn hide_cursor(&mut self) -> Result<(), Self::Error> {
        self.0.borrow_mut().hide_cursor()
    }

    fn show_cursor(&mut self) -> Result<(), Self::Error> {
        self.0.borrow_mut().show_cursor()
    }

    fn get_cursor_position(&mut self) -> Result<Position, Self::Error> {
        self.0.borrow_mut().get_cursor_position()
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> Result<(), Self::Error> {
        self.0.borrow_mut().set_cursor_position(position)
    }

    fn clear(&mut self) -> Result<(), Self::Error> {
        self.0.borrow_mut().clear()
    }

    fn clear_region(&mut self, clear_type: ClearType) -> Result<(), Self::Error> {
        self.0.borrow_mut().clear_region(clear_type)
    }

    fn size(&self) -> Result<Size, Self::Error> {
        self.0.borrow().size()
    }

    fn window_size(&mut self) -> Result<WindowSize, Self::Error> {
        self.0.borrow_mut().window_size()
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.0.borrow_mut().flush()
    }
}

#[test]
fn loop_draws_acts_and_stops() {
    let backend = Shared::new(100, 30);
    let mut terminal = Terminal::new(backend.clone()).unwrap();
    let mut app = app();
    // `None` is a wait that timed out.
    let mut inputs: VecDeque<Option<Input>> = VecDeque::from([
        Some(key('?')),
        None,
        Some(code(KeyCode::Esc)),
        Some(key('r')),
        Some(key('s')),
        Some(key('q')),
    ]);
    let mut help_shown = false;
    let mut next = || -> Result<Option<Input>, Error> {
        let input = inputs.pop_front().expect("the loop asked for more input");
        if let Some(Input::Key { event, .. }) = &input
            && event.code == KeyCode::Esc
        {
            help_shown = backend.text().contains("o   onboard: klavo onboard");
        }
        Ok(input)
    };
    let mut requests = Vec::new();
    let mut act = |_: &mut App, request: Request| -> Result<bool, Error> {
        let go_on = request != Request::Quit;
        requests.push(request);
        Ok(go_on)
    };
    event_loop(&mut terminal, &mut app, &mut next, &mut act).unwrap();
    assert!(help_shown, "the help wasn't on screen after `?`");
    assert_eq!(
        requests,
        vec![
            Request::Reload,
            Request::Commands(vec![vec!["sync".to_string()]]),
            Request::Quit,
        ]
    );
    let t = backend.text();
    assert!(t.contains("Klavo · repo"), "{t}");
    assert!(!t.contains("o   onboard: klavo onboard"), "{t}");
}

#[test]
fn resize_redraws() {
    let backend = Shared::new(100, 30);
    let mut terminal = Terminal::new(backend.clone()).unwrap();
    let mut app = app();
    let mut step = 0;
    let mut small = String::new();
    let mut next = || -> Result<Option<Input>, Error> {
        step += 1;
        match step {
            1 => {
                assert!(backend.text().contains("Klavo · repo"));
                backend.0.borrow_mut().resize(40, 8);
                Ok(Some(Input::Resize))
            }
            2 => {
                small = backend.text();
                Ok(Some(key('q')))
            }
            _ => panic!("the loop didn't stop at `q`"),
        }
    };
    let mut act =
        |_: &mut App, request: Request| -> Result<bool, Error> { Ok(request != Request::Quit) };
    event_loop(&mut terminal, &mut app, &mut next, &mut act).unwrap();
    assert!(small.contains("Make the window at least 60×12."), "{small}");
    assert!(!small.contains("Klavo · repo"), "{small}");
}

/// Records what the guard did to the terminal.
struct Recording(Arc<Mutex<Vec<&'static str>>>);

impl Recording {
    fn note(&self, what: &'static str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(what);
    }
}

impl Term for Recording {
    fn enter(&mut self) -> Result<(), Error> {
        self.note("enter");
        Ok(())
    }

    fn leave(&mut self) -> Result<(), Error> {
        self.note("leave");
        Ok(())
    }
}

fn log() -> Arc<Mutex<Vec<&'static str>>> {
    Arc::new(Mutex::new(Vec::new()))
}

fn seen(log: &Arc<Mutex<Vec<&'static str>>>) -> Vec<&'static str> {
    log.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[test]
fn restore_runs_on_drop_and_on_panic() {
    let dropped = log();
    {
        let _guard = Guard::new(Recording(dropped.clone())).unwrap();
    }
    assert_eq!(seen(&dropped), ["enter", "leave"]);

    let panicked = log();
    let held = panicked.clone();
    let result = std::panic::catch_unwind(move || {
        let _guard = Guard::new(Recording(held)).unwrap();
        panic!("a panic while the screen is held");
    });
    assert!(result.is_err());
    assert_eq!(seen(&panicked), ["enter", "leave"]);

    let twice = log();
    {
        let mut guard = Guard::new(Recording(twice.clone())).unwrap();
        guard.leave().unwrap();
        guard.leave().unwrap();
    }
    assert_eq!(seen(&twice), ["enter", "leave"]);

    let again = log();
    {
        let mut guard = Guard::new(Recording(again.clone())).unwrap();
        guard.leave().unwrap();
        guard.enter().unwrap();
    }
    assert_eq!(seen(&again), ["enter", "leave", "enter", "leave"]);
}
