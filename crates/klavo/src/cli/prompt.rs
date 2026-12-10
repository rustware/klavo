//! Questions asked in the terminal.
//!
//! What counts as an answer is decided by pure functions over [`TermEvent`]s;
//! the terminal code only turns key presses into events.

use crate::Error;
use crate::key::FoundKey;
use crate::prompt::Prompt;
use crate::term::{clean, clean_line};
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind, KeyModifiers,
};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use std::io::{self, Write};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// One thing the person did at the keyboard.
#[derive(Clone, PartialEq, Eq)]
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

/// Shows only the variant: events can hold a secret being typed.
impl std::fmt::Debug for TermEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TermEvent::Key(_) => "Key",
            TermEvent::Enter => "Enter",
            TermEvent::Backspace => "Backspace",
            TermEvent::Paste(_) => "Paste",
            TermEvent::Other => "Other",
        })
    }
}

/// An Enter arriving sooner than this after the previous event was pasted,
/// not typed (terminals without bracketed paste deliver pastes as key events).
pub const MIN_ENTER_GAP: Duration = Duration::from_millis(15);

/// Turns events with the time since the previous one into the list the
/// answer functions read. With `min_gap`, an Enter that comes sooner than
/// that after the previous event poisons the line. The source is left
/// holding only `Other`s.
pub fn settle(timed: &mut [(TermEvent, Duration)], min_gap: Option<Duration>) -> Vec<TermEvent> {
    let mut out = Vec::with_capacity(timed.len() + 1);
    for (slot, gap) in timed.iter_mut() {
        // Move the event out and wipe what it leaves in the source.
        let e = match &mut *slot {
            TermEvent::Key(c) => {
                let k = TermEvent::Key(*c);
                c.zeroize();
                k
            }
            other => std::mem::replace(other, TermEvent::Other),
        };
        *slot = TermEvent::Other;
        if e == TermEvent::Enter && min_gap.is_some_and(|m| *gap < m) {
            out.push(TermEvent::Other);
        }
        out.push(e);
    }
    out
}

/// Whether `events` answer a yes/no question with yes: exactly `y` (or `Y`)
/// and then Enter. Pasted text, other keys and anything else never answer yes.
pub fn confirm_answer(events: &[TermEvent]) -> bool {
    typed_line(events).is_some_and(|line| line == "y" || line == "Y")
}

/// Whether `events` answer "Edit again? [Y/n]" with yes: anything but a
/// typed `n` (or `N`). Editing again only reopens the editor, so a pasted or
/// unclear answer keeps the person's text rather than discarding it.
pub fn edit_again_answer(events: &[TermEvent]) -> bool {
    typed_line(events).is_none_or(|line| line != "n" && line != "N")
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

const SECRET_CAPACITY: usize = 4096;
/// The most events a hidden answer can hold. The buffer never grows past it,
/// because growing would leave a copy of what was typed behind.
pub const MAX_EVENTS: usize = 8192;

/// Appends without ever leaving an unscrubbed copy behind: when the buffer
/// is full, the value moves to a bigger one and the old one is wiped.
fn push_str(value: &mut Zeroizing<String>, s: &str) {
    if value.len() + s.len() > value.capacity() {
        let mut bigger = Zeroizing::new(String::with_capacity(
            (value.capacity() + s.len()).max(1) * 2,
        ));
        bigger.push_str(value);
        std::mem::swap(value, &mut bigger);
    }
    value.push_str(s);
}

/// The value typed (or pasted) before Enter; `None` if Enter never came.
pub fn read_secret_line(events: &[TermEvent]) -> Option<Zeroizing<String>> {
    let mut value = Zeroizing::new(String::with_capacity(SECRET_CAPACITY));
    for e in events {
        match e {
            TermEvent::Key(c) => push_str(&mut value, c.encode_utf8(&mut [0; 4])),
            TermEvent::Paste(s) => push_str(&mut value, s),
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
pub(crate) fn scrub(events: &mut [TermEvent]) {
    for e in events {
        match e {
            TermEvent::Paste(s) => s.zeroize(),
            TermEvent::Key(c) => c.zeroize(),
            _ => {}
        }
        *e = TermEvent::Other;
    }
}

pub(crate) fn scrub_timed(timed: &mut [(TermEvent, Duration)]) {
    for (e, _) in timed {
        scrub(std::slice::from_mut(e));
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
        // Without bracketed paste (a legacy console) pastes are caught by
        // their timing instead.
        let _ = crossterm::execute!(io::stderr(), EnableBracketedPaste);
        // Whatever was typed or pasted before the question is not an answer.
        while wait_event(Duration::ZERO)? {
            event::read().map_err(io_err)?;
        }
        Ok(guard)
    }
}

/// Waits up to `timeout` for the terminal to have input. `false` on timeout
/// or when a signal interrupts the wait. A terminal that hung up (its window
/// closed, the connection dropped) is [`Error::Cancelled`].
///
/// crossterm keeps reading a hung-up terminal forever, so it is only asked
/// once the terminal itself has been checked.
#[cfg(unix)]
fn terminal_ready(timeout: Duration) -> Result<bool, Error> {
    // SAFETY: isatty only inspects the descriptor.
    if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 {
        // crossterm reads /dev/tty then; questions are only asked with
        // stdin a terminal, so this is not expected.
        return Ok(true);
    }
    let mut fd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
    // SAFETY: one valid pollfd, and its count.
    let n = unsafe { libc::poll(&mut fd, 1, ms) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(io_err(e))
        };
    }
    if fd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
        return Err(Error::Cancelled);
    }
    Ok(fd.revents & libc::POLLIN != 0)
}

/// Elsewhere there is no terminal check: [`wait_steps`] never calls this,
/// and crossterm's own wait is used.
#[cfg(not(unix))]
fn terminal_ready(_timeout: Duration) -> Result<bool, Error> {
    Ok(true)
}

/// Whether an event can be read within `timeout`. On Unix the terminal is
/// checked before every call into crossterm; see [`wait_steps`].
pub(crate) fn wait_event(timeout: Duration) -> Result<bool, Error> {
    wait_steps(cfg!(unix), timeout, &mut terminal_ready, &mut |t| {
        event::poll(t).map_err(io_err)
    })
}

/// The steps of [`wait_event`], with the terminal check (`ready`) and
/// crossterm's poll (`poll`) passed in.
///
/// - On Unix, crossterm can spin forever on a hung-up terminal, so it is
///   only ever polled without waiting: events it already holds come first,
///   and the terminal check does the waiting and notices a hang-up.
/// - Elsewhere there is no terminal check: crossterm waits, once, for the
///   whole `timeout`.
pub fn wait_steps(
    unix: bool,
    timeout: Duration,
    ready: &mut dyn FnMut(Duration) -> Result<bool, Error>,
    poll: &mut dyn FnMut(Duration) -> Result<bool, Error>,
) -> Result<bool, Error> {
    if !unix {
        return poll(timeout);
    }
    let deadline = Instant::now() + timeout;
    loop {
        ready(Duration::ZERO)?;
        if poll(Duration::ZERO)? {
            return Ok(true);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        ready(left)?;
    }
}

impl Drop for RawGuard {
    fn drop(&mut self) {
        let _ = crossterm::execute!(io::stderr(), DisableBracketedPaste);
        let _ = disable_raw_mode();
    }
}

/// How often a question checks its stop condition and the terminal.
const STOP_CHECK: Duration = Duration::from_millis(100);

/// Reads events until Enter. `None` means Ctrl-C. With `echo`, typed
/// characters are shown. With `typed_only`, an Enter that arrives in a burst
/// poisons the line (see [`settle`]). Waiting is in short steps; it ends
/// with [`Error::Cancelled`] once `stop` says so or the terminal hangs up.
fn collect(
    echo: bool,
    typed_only: bool,
    stop: Option<&dyn Fn() -> bool>,
) -> Result<Option<Vec<TermEvent>>, Error> {
    let mut err = io::stderr();
    let mut events: Vec<(TermEvent, Duration)> = Vec::with_capacity(MAX_EVENTS);
    let mut last = Instant::now();
    loop {
        if stop.is_some_and(|stop| stop()) {
            scrub_timed(&mut events);
            return Err(Error::Cancelled);
        }
        // Wait in short steps, so `stop` is checked and a hung-up terminal
        // is noticed; never block inside crossterm.
        match wait_event(STOP_CHECK) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => {
                scrub_timed(&mut events);
                return Err(e);
            }
        }
        let read = match event::read() {
            Ok(r) => r,
            Err(e) => {
                scrub_timed(&mut events);
                return Err(io_err(e));
            }
        };
        let ev = match read {
            Event::Paste(s) => TermEvent::Paste(s),
            Event::Key(k) if k.kind != KeyEventKind::Release => match k.code {
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    scrub_timed(&mut events);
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
        if events.len() + 1 >= MAX_EVENTS {
            // Never grow the buffer: growing would leave a copy behind.
            scrub_timed(&mut events);
            return Err(Error::Cancelled);
        }
        let now = Instant::now();
        events.push((ev, now - last));
        last = now;
        if done {
            let _ = write!(err, "\r\n");
            let gap = typed_only.then_some(MIN_ENTER_GAP);
            let settled = settle(&mut events, gap);
            return Ok(Some(settled));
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
        clean_line(&key.key.fingerprint()),
        clean_line(&key.key.comment),
        clean_line(agent_label),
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
            let Some(events) = collect(true, true, None)? else {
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
        Ok(collect(true, true, None)?.is_some_and(|events| confirm_answer(&events)))
    }

    fn secret(&mut self, label: &str) -> Result<Zeroizing<String>, Error> {
        let _guard = RawGuard::enter()?;
        say(&format!("{}: ", raw_text(label)));
        let Some(mut events) = collect(false, false, None)? else {
            return Err(Error::Cancelled);
        };
        let value = read_secret_line(&events);
        scrub(&mut events);
        value.ok_or(Error::Cancelled)
    }
}

/// Asks "<question> [Y/n]" in the terminal, where Enter alone means yes.
/// Ctrl-C cancels, and so does `stop` turning true while it waits.
pub fn ask_edit_again(question: &str, stop: &dyn Fn() -> bool) -> Result<bool, Error> {
    let _guard = RawGuard::enter()?;
    say(&format!("{} [Y/n] ", raw_text(question)));
    let Some(events) = collect(true, false, Some(stop))? else {
        return Err(Error::Cancelled);
    };
    Ok(edit_again_answer(&events))
}
