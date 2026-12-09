//! Questions asked in the terminal.
//!
//! What counts as an answer is decided by pure functions over [`TermEvent`]s;
//! the terminal code only turns key presses into events.

use crate::Error;
use crate::key::FoundKey;
use crate::prompt::Prompt;
use crate::term::clean;
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind, KeyModifiers,
};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use std::io::{self, Write};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// One thing the person did at the keyboard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TermEvent {
    /// A typed character.
    Key(char),
    Enter,
    Backspace,
    /// Text the terminal pasted in one piece.
    Paste(String),
    /// Any other key.
    Other,
}

/// Whether `events` answer a yes/no question with yes: exactly `y` (or `Y`)
/// and then Enter. Pasted text, other keys and anything else never answer yes.
pub fn confirm_answer(events: &[TermEvent]) -> bool {
    typed_line(events).is_some_and(|line| line == "y" || line == "Y")
}

/// The number typed for a list of `len` entries, as an index.
pub fn pick_answer(events: &[TermEvent], len: usize) -> Option<usize> {
    let n: usize = typed_line(events)?.parse().ok()?;
    (1..=len).contains(&n).then(|| n - 1)
}

/// The line typed before Enter, or `None` if Enter never came or the line
/// holds anything but typed characters.
fn typed_line(events: &[TermEvent]) -> Option<String> {
    let mut line = String::new();
    let mut clean = true;
    for e in events {
        match e {
            TermEvent::Key(c) => line.push(*c),
            TermEvent::Backspace => {
                line.pop();
            }
            TermEvent::Enter => return clean.then_some(line),
            TermEvent::Paste(_) | TermEvent::Other => clean = false,
        }
    }
    None
}

/// The value typed (or pasted) before Enter; `None` if Enter never came.
pub fn read_secret_line(events: &[TermEvent]) -> Option<Zeroizing<String>> {
    let mut value = Zeroizing::new(String::new());
    for e in events {
        match e {
            TermEvent::Key(c) => value.push(*c),
            TermEvent::Paste(s) => value.push_str(s),
            TermEvent::Backspace => {
                value.pop();
            }
            TermEvent::Enter => return Some(value),
            TermEvent::Other => {}
        }
    }
    None
}

/// Overwrites what the events held so typed secrets don't linger.
fn scrub(events: &mut [TermEvent]) {
    for e in events {
        if let TermEvent::Paste(s) = e {
            s.zeroize();
        }
        *e = TermEvent::Other;
    }
}

fn io_err(source: io::Error) -> Error {
    Error::Io {
        path: "the terminal".into(),
        source,
    }
}

/// Raw mode and bracketed paste, undone when dropped, whichever way we leave.
struct RawGuard;

impl RawGuard {
    fn enter() -> Result<RawGuard, Error> {
        enable_raw_mode().map_err(io_err)?;
        let guard = RawGuard;
        crossterm::execute!(io::stderr(), EnableBracketedPaste).map_err(io_err)?;
        // Whatever was typed or pasted before the question is not an answer.
        while event::poll(Duration::ZERO).map_err(io_err)? {
            event::read().map_err(io_err)?;
        }
        Ok(guard)
    }
}

impl Drop for RawGuard {
    fn drop(&mut self) {
        let _ = crossterm::execute!(io::stderr(), DisableBracketedPaste);
        let _ = disable_raw_mode();
    }
}

/// Reads events until Enter. `None` means Ctrl-C. With `echo`, typed
/// characters are shown.
fn collect(echo: bool) -> Result<Option<Vec<TermEvent>>, Error> {
    let mut err = io::stderr();
    let mut events = Vec::new();
    loop {
        let ev = match event::read().map_err(io_err)? {
            Event::Paste(s) => TermEvent::Paste(s),
            Event::Key(k) if k.kind != KeyEventKind::Release => match k.code {
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    scrub(&mut events);
                    return Ok(None);
                }
                KeyCode::Char(c) if (k.modifiers - KeyModifiers::SHIFT).is_empty() => {
                    TermEvent::Key(c)
                }
                KeyCode::Enter => TermEvent::Enter,
                KeyCode::Backspace => TermEvent::Backspace,
                _ => TermEvent::Other,
            },
            // Resizes, focus changes and the mouse are not answers.
            _ => continue,
        };
        if echo {
            match &ev {
                TermEvent::Key(c) => {
                    let _ = write!(err, "{c}");
                }
                TermEvent::Backspace => {
                    let _ = write!(err, "\u{8} \u{8}");
                }
                _ => {}
            }
            let _ = err.flush();
        }
        let done = ev == TermEvent::Enter;
        events.push(ev);
        if done {
            let _ = write!(err, "\r\n");
            return Ok(Some(events));
        }
    }
}

/// Text for the raw-mode terminal, where a newline needs a carriage return.
fn raw_text(s: &str) -> String {
    clean(s).replace('\n', "\r\n")
}

fn say(text: &str) {
    let mut err = io::stderr();
    let _ = write!(err, "{text}");
    let _ = err.flush();
}

/// Asks in the terminal. Prompts go to stderr, so stdout stays for output.
pub struct TerminalPrompt {
    agent_labels: Vec<String>,
}

impl TerminalPrompt {
    /// `agent_labels[i]` names the agent a [`FoundKey`] with `agent == i`
    /// came from, e.g. its kind and location.
    pub fn new(agent_labels: Vec<String>) -> TerminalPrompt {
        TerminalPrompt { agent_labels }
    }
}

/// One line of the key list: `  N) fingerprint comment (agent)`, every part
/// made safe to print. Lines are joined with `\n` by the caller.
pub fn pick_line(n: usize, key: &FoundKey, agent_label: &str) -> String {
    format!(
        "  {n}) {} {} ({})",
        clean(&key.key.fingerprint()),
        clean(&key.key.comment),
        clean(agent_label),
    )
}

impl Prompt for TerminalPrompt {
    fn interactive(&self) -> bool {
        true
    }

    fn pick_key(&mut self, keys: &[FoundKey]) -> Result<usize, Error> {
        let _guard = RawGuard::enter()?;
        say("Which of these SSH keys is yours?\r\n");
        for (i, k) in keys.iter().enumerate() {
            let label = self
                .agent_labels
                .get(k.agent)
                .map_or("unknown agent", |l| l);
            say(&format!("{}\r\n", pick_line(i + 1, k, label)));
        }
        loop {
            say(&format!("Number (1-{}): ", keys.len()));
            let Some(events) = collect(true)? else {
                return Err(Error::Cancelled);
            };
            if let Some(i) = pick_answer(&events, keys.len()) {
                return Ok(i);
            }
            say("Type one of the numbers above, then Enter.\r\n");
        }
    }

    fn confirm(&mut self, question: &str) -> Result<bool, Error> {
        let _guard = RawGuard::enter()?;
        say(&format!("{} [y/N] ", raw_text(question)));
        Ok(collect(true)?.is_some_and(|events| confirm_answer(&events)))
    }

    fn secret(&mut self, label: &str) -> Result<Zeroizing<String>, Error> {
        let _guard = RawGuard::enter()?;
        say(&format!("{}: ", raw_text(label)));
        let Some(mut events) = collect(false)? else {
            return Err(Error::Cancelled);
        };
        let value = read_secret_line(&events);
        scrub(&mut events);
        value.ok_or(Error::Cancelled)
    }
}
