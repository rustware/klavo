//! What the full-screen view knows and how it answers keys.
//!
//! Nothing here touches the terminal. The view hands in what the person did
//! as [`Input`]s and gets back at most one [`Request`] for each: a list of
//! `klavo` argument lists to run, or the one thing that can't be an argument
//! list, a value typed hidden.

use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use zeroize::Zeroizing;

use crate::Error;
use crate::cli::prompt::{
    MAX_EVENTS, MIN_ENTER_GAP, TermEvent, confirm_answer, read_secret_line, scrub, scrub_timed,
    settle,
};
use crate::cli::render::{self, state_word};
use crate::config::for_member;
use crate::files::FileState;
use crate::ops::Status;
use crate::term::{clean_line, is_unsafe};

/// The longest a line typed into a text dialog can be, in characters.
const TEXT_LIMIT: usize = 4096;

/// What the view found when it looked at the repository.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)] // one value, held while the view is open
pub enum Loaded {
    Ready(Status),
    NoSopsYaml,
    /// A `.sops.yaml` that isn't set up for Klavo yet.
    NoKlavoSection,
    /// An error, already rendered for the screen.
    Failed(String),
}

impl Loaded {
    /// What the view shows when it couldn't read the repository's status.
    pub fn from_error(e: &Error) -> Loaded {
        match e {
            Error::NoSopsYaml => Loaded::NoSopsYaml,
            Error::NoKlavoSection => Loaded::NoKlavoSection,
            e => Loaded::Failed(render::error(e)),
        }
    }
}

/// One thing the person did.
pub enum Input {
    /// A key, with the time since the previous input.
    Key {
        event: KeyEvent,
        gap: Duration,
    },
    Paste(String),
    Resize,
}

/// What the view should do next.
#[derive(PartialEq)]
pub enum Request {
    Quit,
    Reload,
    /// `klavo` argument lists, run one after another; each without the program name.
    Commands(Vec<Vec<String>>),
    /// `klavo set`, with the value typed in the view.
    Set {
        path: String,
        name: String,
        value: Zeroizing<String>,
    },
}

/// Never shows the value.
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Request::Quit => f.write_str("Quit"),
            Request::Reload => f.write_str("Reload"),
            Request::Commands(c) => f.debug_tuple("Commands").field(c).finish(),
            Request::Set { path, name, .. } => f
                .debug_struct("Set")
                .field("path", path)
                .field("name", name)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Members,
    Files,
}

/// A person or machine, with a tick per group (in [`App::groups`] order).
/// Text is made safe to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    pub name: String,
    pub machine: bool,
    pub groups: Vec<bool>,
    pub unproven: bool,
    pub me: bool,
}

/// A secret file. Text is made safe to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRow {
    pub path: String,
    pub group: Option<String>,
    /// Whose personal folder it is in.
    pub owner: Option<String>,
    pub state: &'static str,
    pub attention: bool,
}

/// Your personal folder: where it is, and how many files it holds. The
/// folder needn't exist: git keeps no empty folders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalFolder {
    /// The personal patterns with your name in them, safe to print.
    pub paths: Vec<String>,
    pub files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dialog {
    Help,
    Message(String),
    /// A line being typed.
    Text {
        title: String,
        value: String,
    },
    Checklist {
        title: String,
        items: Vec<(String, bool)>,
        cursor: usize,
    },
    /// A question answered by a typed `y` and Enter; `typed` is what was
    /// typed so far (pasted text is not shown).
    Confirm {
        text: String,
        typed: String,
    },
    /// A hidden value; `len` is how many characters to draw as dots.
    Secret {
        label: String,
        len: usize,
    },
}

/// What the open dialog is for, with the answers collected so far.
enum Flow {
    None,
    AddLine,
    AddGroups { line: String },
    Grants { name: String, had: Vec<bool> },
    Onboard,
    Remove { name: String },
    Create,
    SetName { path: String },
    SetValue { path: String, name: String },
    GroupName,
    GroupPatterns { name: String },
    GroupKubernetes { name: String, patterns: Vec<String> },
    Kubernetes { had: Vec<bool> },
    Personal,
}

/// The one item of the new group's last step.
const KUBERNETES_ITEM: &str = "Only Kubernetes Secrets: encrypt only data and stringData";

pub struct App {
    repo: String,
    /// Whether changes are committed: false outside a git repository.
    git: bool,
    you: String,
    color: bool,
    loaded: Loaded,
    focus: Focus,
    member_sel: usize,
    file_sel: usize,
    dialog: Option<Dialog>,
    flow: Flow,
    /// What a confirmation or a hidden value has been typed so far. Never
    /// grows past its capacity, so no copy of it is left behind.
    events: Vec<(TermEvent, Duration)>,
}

impl Drop for App {
    fn drop(&mut self) {
        scrub_timed(&mut self.events);
    }
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn run(list: &[&str]) -> Option<Request> {
    Some(Request::Commands(vec![args(list)]))
}

fn safe(s: &str) -> String {
    clean_line(s).into_owned()
}

/// Whether a key press is a typed character rather than a shortcut.
fn typed(mods: KeyModifiers) -> bool {
    (mods - KeyModifiers::SHIFT).is_empty()
}

impl App {
    pub fn new(repo: String, you: String, loaded: Loaded, color: bool) -> App {
        App {
            repo: safe(&repo),
            git: true,
            you: safe(&you),
            color,
            loaded,
            focus: Focus::Members,
            member_sel: 0,
            file_sel: 0,
            dialog: None,
            flow: Flow::None,
            events: Vec::new(),
        }
    }

    /// Says that changes aren't committed: the folder isn't in a git repository.
    pub fn without_git(mut self) -> App {
        self.git = false;
        self
    }

    /// Takes a fresh look at the repository, keeping the selected member and
    /// file when they are still there.
    pub fn reload(&mut self, you: String, loaded: Loaded) {
        let member = self.member_name(self.member_sel);
        let file = self.file_path(self.file_sel);
        self.finish();
        self.you = safe(&you);
        self.loaded = loaded;
        let members = self.member_names();
        let files = self.file_paths();
        self.member_sel = member
            .and_then(|m| members.iter().position(|n| *n == m))
            .unwrap_or(0);
        self.file_sel = file
            .and_then(|f| files.iter().position(|p| *p == f))
            .unwrap_or(0);
        self.clamp();
    }

    pub fn repo(&self) -> &str {
        &self.repo
    }

    pub fn you(&self) -> &str {
        &self.you
    }

    pub fn color(&self) -> bool {
        self.color
    }

    pub fn loaded(&self) -> &Loaded {
        &self.loaded
    }

    fn status(&self) -> Option<&Status> {
        match &self.loaded {
            Loaded::Ready(s) => Some(s),
            _ => None,
        }
    }

    /// Group names as `.sops.yaml` has them.
    fn group_names(&self) -> Vec<String> {
        self.status()
            .map(|s| s.klavo.groups.iter().map(|g| g.name.clone()).collect())
            .unwrap_or_default()
    }

    /// People, then machines, as `.sops.yaml` has them.
    fn member_names(&self) -> Vec<String> {
        self.status()
            .map(|s| {
                let k = &s.klavo;
                let people = k.people.iter().map(|p| p.name.clone());
                people.chain(k.machines.iter().map(|m| m.name.clone()))
            })
            .map(Iterator::collect)
            .unwrap_or_default()
    }

    fn file_paths(&self) -> Vec<String> {
        self.status()
            .map(|s| s.files.iter().map(|f| f.path.clone()).collect())
            .unwrap_or_default()
    }

    fn member_name(&self, i: usize) -> Option<String> {
        self.member_names().into_iter().nth(i)
    }

    fn file_path(&self, i: usize) -> Option<String> {
        self.file_paths().into_iter().nth(i)
    }

    /// Group names, safe to print, in `.sops.yaml` order.
    pub fn groups(&self) -> Vec<String> {
        self.group_names().iter().map(|g| safe(g)).collect()
    }

    /// People, then machines.
    pub fn members(&self) -> Vec<MemberRow> {
        let Some(s) = self.status() else {
            return Vec::new();
        };
        let k = &s.klavo;
        let ticks = |name: &str| -> Vec<bool> {
            k.groups
                .iter()
                .map(|g| g.members.iter().any(|m| m == name))
                .collect()
        };
        let me = s.me.as_ref().and_then(|m| m.name.as_deref());
        let people = k.people.iter().map(|p| MemberRow {
            name: safe(&p.name),
            machine: false,
            groups: ticks(&p.name),
            unproven: s.unproven.contains(&p.name),
            me: me == Some(p.name.as_str()),
        });
        let machines = k.machines.iter().map(|m| MemberRow {
            name: safe(&m.name),
            machine: true,
            groups: ticks(&m.name),
            unproven: false,
            me: false,
        });
        people.chain(machines).collect()
    }

    /// The secret files, in the order `status` found them.
    pub fn files(&self) -> Vec<FileRow> {
        let Some(s) = self.status() else {
            return Vec::new();
        };
        s.files
            .iter()
            .map(|f| FileRow {
                path: safe(&f.path),
                group: f.group.as_deref().map(safe),
                owner: f.owner.as_deref().map(safe),
                state: state_word(f),
                attention: f.needs_attention(),
            })
            .collect()
    }

    /// Whether each group (in [`App::groups`] order) encrypts only `data`
    /// and `stringData`, for Kubernetes Secrets.
    pub fn kubernetes(&self) -> Vec<bool> {
        let Some(s) = self.status() else {
            return Vec::new();
        };
        s.klavo
            .groups
            .iter()
            .map(|g| s.kubernetes.contains(&g.name))
            .collect()
    }

    /// The personal patterns, safe to print; empty when the repository has
    /// no personal folders.
    pub fn personal(&self) -> Vec<String> {
        self.status()
            .map(|s| s.klavo.personal.iter().map(|p| safe(p)).collect())
            .unwrap_or_default()
    }

    /// Your personal folder, when the repository has personal folders and
    /// Klavo knows who you are.
    pub fn personal_folder(&self) -> Option<PersonalFolder> {
        let s = self.status()?;
        if s.klavo.personal.is_empty() {
            return None;
        }
        let me = s.me.as_ref()?.name.as_deref()?;
        Some(PersonalFolder {
            paths: s
                .klavo
                .personal
                .iter()
                .map(|p| safe(&for_member(p, me)))
                .collect(),
            files: s
                .files
                .iter()
                .filter(|f| f.owner.as_deref() == Some(me))
                .count(),
        })
    }

    pub fn focus(&self) -> Focus {
        self.focus
    }

    /// The selected row in the focused list.
    pub fn selected(&self) -> usize {
        match self.focus {
            Focus::Members => self.member_sel,
            Focus::Files => self.file_sel,
        }
    }

    /// The selected person or machine, `None` when there are none.
    pub fn member_selected(&self) -> Option<usize> {
        (!self.member_names().is_empty()).then_some(self.member_sel)
    }

    /// The selected file, `None` when there are none.
    pub fn file_selected(&self) -> Option<usize> {
        (!self.file_paths().is_empty()).then_some(self.file_sel)
    }

    pub fn dialog(&self) -> Option<&Dialog> {
        self.dialog.as_ref()
    }

    /// How many files need `sync` or a person's attention.
    pub fn attention(&self) -> usize {
        self.status().map_or(0, |s| {
            s.files.iter().filter(|f| f.needs_attention()).count()
        })
    }

    /// Whether nothing needs attention: no file, and no person who has to
    /// onboard.
    pub fn up_to_date(&self) -> bool {
        self.status().is_none_or(|s| !s.needs_attention())
    }

    /// The people who have to run `klavo onboard` before `sync` encrypts
    /// anything, safe to print.
    pub fn needs_onboard(&self) -> Vec<String> {
        self.status()
            .map(|s| s.unproven.iter().map(|n| safe(n)).collect())
            .unwrap_or_default()
    }

    /// Whether some file is one `sync` re-encrypts.
    pub fn sync_helps(&self) -> bool {
        self.status().is_some_and(|s| {
            s.files.iter().any(|f| {
                matches!(
                    f.state,
                    FileState::NeedsSync { .. } | FileState::UnknownRecipients { .. }
                )
            })
        })
    }

    fn clamp(&mut self) {
        let (m, f) = (self.member_names().len(), self.file_paths().len());
        self.member_sel = self.member_sel.min(m.saturating_sub(1));
        self.file_sel = self.file_sel.min(f.saturating_sub(1));
    }

    /// Closes the dialog and forgets what it was collecting.
    fn finish(&mut self) {
        self.dialog = None;
        self.flow = Flow::None;
        scrub_timed(&mut self.events);
        self.events.clear();
    }

    pub fn key(&mut self, input: Input) -> Option<Request> {
        let (event, gap) = match input {
            Input::Key { event, gap } => (event, gap),
            Input::Paste(text) => return self.paste(text),
            Input::Resize => return None,
        };
        if event.kind == KeyEventKind::Release {
            return None;
        }
        if event.code == KeyCode::Char('c') && event.modifiers.contains(KeyModifiers::CONTROL) {
            self.finish();
            return Some(Request::Quit);
        }
        // Terminals without bracketed paste deliver a paste as keys that
        // come faster than anyone types: such a key never acts or accepts.
        // It still goes into a line being typed, and confirmations and
        // hidden values judge it themselves.
        let pasted = gap < MIN_ENTER_GAP;
        if self.dialog.is_some() {
            if pasted && self.burst_ignored(event.code) {
                return None;
            }
            return self.dialog_key(event.code, event.modifiers, gap);
        }
        if pasted {
            return None;
        }
        if typed(event.modifiers) {
            return self.main_key(event.code);
        }
        None
    }

    /// Whether the open dialog ignores `code` when it comes in a burst:
    /// Enter, which would accept, and Space, which would tick a group.
    fn burst_ignored(&self, code: KeyCode) -> bool {
        match self.dialog {
            Some(Dialog::Text { .. }) => code == KeyCode::Enter,
            Some(Dialog::Checklist { .. }) => matches!(code, KeyCode::Enter | KeyCode::Char(' ')),
            _ => false,
        }
    }

    fn paste(&mut self, text: String) -> Option<Request> {
        match &mut self.dialog {
            Some(Dialog::Text { value, .. }) => add_text(value, &text),
            Some(Dialog::Confirm { .. }) => {
                self.push_event(TermEvent::Paste(text), Duration::ZERO);
            }
            Some(Dialog::Secret { .. }) => {
                let added = text.chars().count();
                if self.push_event(TermEvent::Paste(text), Duration::ZERO)
                    && let Some(Dialog::Secret { len, .. }) = &mut self.dialog
                {
                    *len += added;
                }
            }
            _ => {}
        }
        None
    }

    /// Adds to the answer being typed. `false` when the buffer was full: the
    /// dialog is then cancelled.
    fn push_event(&mut self, event: TermEvent, gap: Duration) -> bool {
        if self.events.len() + 1 >= MAX_EVENTS {
            // Never grow the buffer: growing would leave a copy behind.
            let mut event = event;
            scrub(std::slice::from_mut(&mut event));
            self.finish();
            return false;
        }
        self.events.push((event, gap));
        true
    }

    fn open_text(&mut self, title: &str, flow: Flow) {
        self.dialog = Some(Dialog::Text {
            title: title.into(),
            value: String::new(),
        });
        self.flow = flow;
    }

    fn open_groups(&mut self, title: String, ticks: &[bool], flow: Flow) {
        let items = self
            .groups()
            .into_iter()
            .enumerate()
            .map(|(i, g)| (g, ticks.get(i).copied().unwrap_or(false)))
            .collect();
        self.dialog = Some(Dialog::Checklist {
            title,
            items,
            cursor: 0,
        });
        self.flow = flow;
    }

    fn message(&mut self, text: &str) {
        self.finish();
        self.dialog = Some(Dialog::Message(text.into()));
    }

    fn main_key(&mut self, code: KeyCode) -> Option<Request> {
        match code {
            KeyCode::Char('q') => return Some(Request::Quit),
            KeyCode::Char('?') => {
                self.dialog = Some(Dialog::Help);
                return None;
            }
            _ => {}
        }
        match &self.loaded {
            Loaded::NoSopsYaml | Loaded::NoKlavoSection => {
                return (code == KeyCode::Char('i'))
                    .then(|| run(&["init"]))
                    .flatten();
            }
            Loaded::Failed(_) => {
                return match code {
                    KeyCode::Char('r') => Some(Request::Reload),
                    KeyCode::Char('w') => run(&["whoami"]),
                    _ => None,
                };
            }
            Loaded::Ready(_) => {}
        }
        match code {
            KeyCode::Char('r') => return Some(Request::Reload),
            KeyCode::Char('s') => return run(&["sync"]),
            KeyCode::Char('w') => return run(&["whoami"]),
            KeyCode::Tab | KeyCode::BackTab => {
                self.focus = match self.focus {
                    Focus::Members => Focus::Files,
                    Focus::Files => Focus::Members,
                };
            }
            KeyCode::Up | KeyCode::Char('k') => self.step(false),
            KeyCode::Down | KeyCode::Char('j') => self.step(true),
            KeyCode::Char('a') => self.open_text(
                "Paste the line `klavo whoami` printed for them",
                Flow::AddLine,
            ),
            KeyCode::Char('o') => self.open_groups(
                "Onboard yourself into which groups? (none ticked: the default)".into(),
                &[],
                Flow::Onboard,
            ),
            KeyCode::Char('g') => {
                if let Some(name) = self.member_name(self.member_sel) {
                    let had = self.members()[self.member_sel].groups.clone();
                    let title = format!("Groups for {}", safe(&name));
                    self.open_groups(title, &had.clone(), Flow::Grants { name, had });
                }
            }
            KeyCode::Char('d') => {
                if let Some(name) = self.member_name(self.member_sel) {
                    self.dialog = Some(Dialog::Confirm {
                        text: format!(
                            "Remove {} from every group and from .sops.yaml?{} Type y, then Enter.",
                            safe(&name),
                            if self.git {
                                " Klavo commits the change on a new branch and pushes it."
                            } else {
                                ""
                            }
                        ),
                        typed: String::new(),
                    });
                    self.events = Vec::with_capacity(MAX_EVENTS);
                    self.flow = Flow::Remove { name };
                }
            }
            KeyCode::Char('e') => match self.file_path(self.file_sel) {
                Some(path) => {
                    return Some(Request::Commands(vec![args(&["edit", "--", &path])]));
                }
                None => self.no_file(),
            },
            KeyCode::Char('c') => self.open_text(
                "New file, relative to the folder that holds .sops.yaml",
                Flow::Create,
            ),
            KeyCode::Char('v') => match self.file_path(self.file_sel) {
                Some(path) => self.open_text(
                    &format!("Name of the value to set in {}", safe(&path)),
                    Flow::SetName { path },
                ),
                None => self.no_file(),
            },
            KeyCode::Char('n') => self.open_text("Name of the new group", Flow::GroupName),
            KeyCode::Char('t') => {
                let had = self.kubernetes();
                self.open_groups(
                    "Which groups hold Kubernetes Secrets? (ticked: only data and stringData \
                     are encrypted)"
                        .into(),
                    &had.clone(),
                    Flow::Kubernetes { had },
                );
            }
            KeyCode::Char('p') => {
                let now = self.personal();
                let title = if now.is_empty() {
                    "Personal folders: path patterns with {name} in them, such as \
                     secrets/personal/{name}/**"
                        .to_string()
                } else {
                    format!(
                        "Personal folders, now {}: the new patterns, with {{name}} in them \
                         (klavo personal --off turns them off)",
                        now.join(" ")
                    )
                };
                self.open_text(&title, Flow::Personal);
            }
            _ => {}
        }
        None
    }

    fn no_file(&mut self) {
        self.message("There are no secret files yet: press c to create one.");
    }

    fn step(&mut self, down: bool) {
        let len = match self.focus {
            Focus::Members => self.member_names().len(),
            Focus::Files => self.file_paths().len(),
        };
        let sel = match self.focus {
            Focus::Members => &mut self.member_sel,
            Focus::Files => &mut self.file_sel,
        };
        *sel = if down {
            (*sel + 1).min(len.saturating_sub(1))
        } else {
            sel.saturating_sub(1)
        };
    }

    fn dialog_key(&mut self, code: KeyCode, mods: KeyModifiers, gap: Duration) -> Option<Request> {
        if code == KeyCode::Esc {
            self.finish();
            return None;
        }
        let dialog = self.dialog.take()?;
        match dialog {
            Dialog::Help | Dialog::Message(_) => {
                if code == KeyCode::Enter {
                    self.finish();
                } else {
                    self.dialog = Some(dialog);
                }
                None
            }
            Dialog::Text { title, mut value } => match code {
                KeyCode::Enter => {
                    let flow = std::mem::replace(&mut self.flow, Flow::None);
                    self.text_done(flow, value)
                }
                other => {
                    match other {
                        KeyCode::Backspace => {
                            value.pop();
                        }
                        KeyCode::Char(c) if typed(mods) => add_text(&mut value, &c.to_string()),
                        _ => {}
                    }
                    self.dialog = Some(Dialog::Text { title, value });
                    None
                }
            },
            Dialog::Checklist {
                title,
                mut items,
                mut cursor,
            } => match code {
                KeyCode::Enter => self.checklist_done(&items),
                other => {
                    match other {
                        KeyCode::Up | KeyCode::Char('k') => cursor = cursor.saturating_sub(1),
                        KeyCode::Down | KeyCode::Char('j') => {
                            cursor = (cursor + 1).min(items.len().saturating_sub(1));
                        }
                        KeyCode::Char(' ') => {
                            if let Some(item) = items.get_mut(cursor) {
                                item.1 = !item.1;
                            }
                        }
                        _ => {}
                    }
                    self.dialog = Some(Dialog::Checklist {
                        title,
                        items,
                        cursor,
                    });
                    None
                }
            },
            Dialog::Confirm { text, mut typed } => {
                let event = match code {
                    KeyCode::Enter => {
                        return self.confirm_done(gap);
                    }
                    KeyCode::Char(c) if self::typed(mods) => {
                        add_text(&mut typed, c.encode_utf8(&mut [0; 4]));
                        TermEvent::Key(c)
                    }
                    KeyCode::Backspace => {
                        typed.pop();
                        TermEvent::Backspace
                    }
                    _ => TermEvent::Other,
                };
                self.dialog = Some(Dialog::Confirm { text, typed });
                self.push_event(event, gap);
                None
            }
            Dialog::Secret { label, len } => {
                self.dialog = Some(Dialog::Secret { label, len });
                match code {
                    KeyCode::Enter => self.secret_done(gap),
                    KeyCode::Char(c) if typed(mods) => {
                        if self.push_event(TermEvent::Key(c), gap)
                            && let Some(Dialog::Secret { len, .. }) = &mut self.dialog
                        {
                            *len += 1;
                        }
                        None
                    }
                    KeyCode::Backspace => {
                        if self.push_event(TermEvent::Backspace, gap)
                            && let Some(Dialog::Secret { len, .. }) = &mut self.dialog
                        {
                            *len = len.saturating_sub(1);
                        }
                        None
                    }
                    _ => None,
                }
            }
        }
    }

    /// An answer typed into a text dialog, with Enter.
    fn text_done(&mut self, flow: Flow, value: String) -> Option<Request> {
        if value.is_empty() {
            self.finish();
            return None;
        }
        match flow {
            Flow::AddLine => {
                self.open_groups(
                    "Add them to which groups?".into(),
                    &[],
                    Flow::AddGroups { line: value },
                );
                None
            }
            Flow::Create => {
                self.finish();
                Some(Request::Commands(vec![args(&["edit", "--", &value])]))
            }
            Flow::SetName { path } => {
                self.finish();
                self.events = Vec::with_capacity(MAX_EVENTS);
                self.dialog = Some(Dialog::Secret {
                    label: format!("Value for {}", safe(&value)),
                    len: 0,
                });
                self.flow = Flow::SetValue { path, name: value };
                None
            }
            Flow::GroupName => {
                self.open_text(
                    "Path patterns for the group, separated by spaces (quote any with spaces)",
                    Flow::GroupPatterns { name: value },
                );
                None
            }
            Flow::GroupPatterns { name } => {
                let patterns = self.patterns(&value, "A group needs at least one path pattern.")?;
                self.finish();
                self.dialog = Some(Dialog::Checklist {
                    title: "What does the group hold?".into(),
                    items: vec![(KUBERNETES_ITEM.into(), false)],
                    cursor: 0,
                });
                self.flow = Flow::GroupKubernetes { name, patterns };
                None
            }
            Flow::Personal => {
                let patterns =
                    self.patterns(&value, "Personal folders need at least one path pattern.")?;
                self.finish();
                let mut list = args(&["personal", "--"]);
                list.extend(patterns);
                Some(Request::Commands(vec![list]))
            }
            _ => {
                self.finish();
                None
            }
        }
    }

    /// Path patterns typed into one line, separated by spaces and quoted as
    /// in a shell. `None`, with a message saying why, when there are none.
    fn patterns(&mut self, value: &str, none: &str) -> Option<Vec<String>> {
        match shell_words::split(value) {
            Ok(patterns) if !patterns.is_empty() => Some(patterns),
            Ok(_) => {
                self.message(none);
                None
            }
            Err(e) => {
                self.message(&format!(
                    "Can't read those patterns ({e}). Close any quote you open, then try again."
                ));
                None
            }
        }
    }

    /// The ticks of a checklist confirmed with Enter.
    fn checklist_done(&mut self, items: &[(String, bool)]) -> Option<Request> {
        let flow = std::mem::replace(&mut self.flow, Flow::None);
        let groups = self.group_names();
        let picked = |want: bool| -> Vec<&String> {
            groups
                .iter()
                .zip(items)
                .filter(|(_, (_, ticked))| *ticked == want)
                .map(|(g, _)| g)
                .collect()
        };
        match flow {
            Flow::AddGroups { line } => {
                let mut list = args(&["add"]);
                for g in picked(true) {
                    list.extend([String::from("-g"), g.clone()]);
                }
                list.extend([String::from("--"), line]);
                self.finish();
                Some(Request::Commands(vec![list]))
            }
            Flow::Onboard => {
                let mut list = args(&["onboard"]);
                for g in picked(true) {
                    list.extend([String::from("-g"), g.clone()]);
                }
                self.finish();
                Some(Request::Commands(vec![list]))
            }
            Flow::Grants { name, had } => {
                let was = |g: &String| {
                    groups
                        .iter()
                        .position(|x| x == g)
                        .is_some_and(|i| had.get(i).copied().unwrap_or(false))
                };
                let grants: Vec<&String> = picked(true).into_iter().filter(|g| !was(g)).collect();
                let revokes: Vec<&String> = picked(false).into_iter().filter(|g| was(g)).collect();
                // Each command is its own branch and pull request, so one
                // step either adds or removes.
                let (action, changed) = match (grants.is_empty(), revokes.is_empty()) {
                    (true, true) => {
                        self.finish();
                        return None;
                    }
                    (false, true) => ("grant", grants),
                    (true, false) => ("revoke", revokes),
                    (false, false) => {
                        self.message(if self.git {
                            "Nothing was changed. Add groups and remove groups in separate steps: \
                             each becomes its own pull request."
                        } else {
                            "Nothing was changed. Add groups and remove groups in separate steps."
                        });
                        return None;
                    }
                };
                let mut list = args(&[action, "--", &name]);
                list.extend(changed.into_iter().cloned());
                self.finish();
                Some(Request::Commands(vec![list]))
            }
            Flow::GroupKubernetes { name, patterns } => {
                let mut list = args(&["group", "add"]);
                if items.first().is_some_and(|(_, ticked)| *ticked) {
                    list.push("--kubernetes".into());
                }
                list.extend([String::from("--"), name]);
                list.extend(patterns);
                self.finish();
                Some(Request::Commands(vec![list]))
            }
            Flow::Kubernetes { had } => {
                let changed: Vec<(&String, bool)> = groups
                    .iter()
                    .zip(items)
                    .zip(had.iter().chain(std::iter::repeat(&false)))
                    .filter(|((_, (_, now)), was)| now != *was)
                    .map(|((g, (_, now)), _)| (g, *now))
                    .collect();
                match changed.as_slice() {
                    [] => {
                        self.finish();
                        None
                    }
                    [(group, on)] => {
                        let flag = if *on {
                            "--kubernetes"
                        } else {
                            "--no-kubernetes"
                        };
                        self.finish();
                        run(&["group", "edit", flag, "--", group])
                    }
                    _ => {
                        self.message(if self.git {
                            "Nothing was changed. Change one group at a time: each becomes its \
                             own pull request."
                        } else {
                            "Nothing was changed. Change one group at a time."
                        });
                        None
                    }
                }
            }
            _ => {
                self.finish();
                None
            }
        }
    }

    /// Enter in a confirmation: only a typed `y` accepts.
    fn confirm_done(&mut self, gap: Duration) -> Option<Request> {
        self.push_event(TermEvent::Enter, gap);
        let mut events = settle(&mut self.events, Some(MIN_ENTER_GAP));
        let yes = confirm_answer(&events);
        scrub(&mut events);
        let flow = std::mem::replace(&mut self.flow, Flow::None);
        self.finish();
        match flow {
            Flow::Remove { name } if yes => {
                Some(Request::Commands(vec![args(&["remove", "--", &name])]))
            }
            Flow::Remove { name } => {
                self.message(&format!(
                    "Not removed: {} stays. Only y, typed and followed by Enter, confirms; \
                     press d to try again.",
                    safe(&name)
                ));
                None
            }
            _ => None,
        }
    }

    /// Enter in the hidden value's dialog.
    fn secret_done(&mut self, gap: Duration) -> Option<Request> {
        self.push_event(TermEvent::Enter, gap);
        let mut events = settle(&mut self.events, None);
        let value = read_secret_line(&events);
        scrub(&mut events);
        let flow = std::mem::replace(&mut self.flow, Flow::None);
        self.finish();
        match (flow, value) {
            (Flow::SetValue { path, name }, Some(value)) if !value.is_empty() => {
                Some(Request::Set { path, name, value })
            }
            _ => None,
        }
    }
}

/// Adds what was typed or pasted, minus anything that isn't plain text, up
/// to the limit. Dropped rather than escaped: it is not what was meant.
fn add_text(value: &mut String, text: &str) {
    let room = TEXT_LIMIT.saturating_sub(value.chars().count());
    value.extend(
        text.chars()
            .filter(|c| !is_unsafe(*c) && *c != '\n' && *c != '\r' && *c != '\t')
            .take(room),
    );
}
