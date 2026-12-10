//! Holding the terminal for the full-screen view, and giving it back.
//!
//! The terminal is given back whichever way the view ends: a [`Guard`]
//! leaves the full screen when dropped (on return, on an error, while a
//! panic unwinds), and [`install_panic_restore`] does it before a panic's
//! message is printed. Leaving twice does nothing the second time.

use std::io;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

use crossterm::cursor::{Hide, Show};
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::Backend;

use super::app::{App, Input, Request};
use super::view;
use crate::Error;

/// What the view needs from a terminal.
pub trait Term {
    /// Raw mode, the alternate screen, bracketed paste, and the cursor hidden.
    fn enter(&mut self) -> Result<(), Error>;
    /// The reverse, in reverse order. Safe to call twice.
    fn leave(&mut self) -> Result<(), Error>;
}

/// Holds a [`Term`] in the full screen; leaves it when dropped.
pub struct Guard<T: Term> {
    term: T,
    entered: bool,
}

impl<T: Term> Guard<T> {
    /// Enters the full screen. If that fails part way, what was done is undone.
    pub fn new(term: T) -> Result<Guard<T>, Error> {
        let mut guard = Guard {
            term,
            entered: false,
        };
        guard.enter()?;
        Ok(guard)
    }

    /// Enters the full screen again, after [`Guard::leave`].
    pub fn enter(&mut self) -> Result<(), Error> {
        if self.entered {
            return Ok(());
        }
        // Marked first, so a failure part way is still undone.
        self.entered = true;
        self.term.enter()
    }

    /// Gives the terminal back; only the first call after entering does anything.
    pub fn leave(&mut self) -> Result<(), Error> {
        if !self.entered {
            return Ok(());
        }
        self.entered = false;
        self.term.leave()
    }
}

impl<T: Term> Drop for Guard<T> {
    fn drop(&mut self) {
        let _ = self.leave();
    }
}

/// Whether Klavo holds the real terminal in the full screen. The panic hook
/// reads it, as it can't reach the [`Guard`].
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// The real terminal, through crossterm.
pub struct Crossterm;

impl Term for Crossterm {
    fn enter(&mut self) -> Result<(), Error> {
        // Marked first, so a failure or panic part way is still undone.
        ACTIVE.store(true, Ordering::SeqCst);
        enable_raw_mode().map_err(io_err)?;
        let mut out = io::stdout();
        execute!(out, EnterAlternateScreen).map_err(io_err)?;
        // Without bracketed paste (a legacy console) pastes are caught by
        // their timing instead.
        let _ = execute!(out, EnableBracketedPaste);
        execute!(out, Hide).map_err(io_err)
    }

    fn leave(&mut self) -> Result<(), Error> {
        restore()
    }
}

/// Gives the real terminal back, if Klavo holds it. Every step is tried,
/// even after one fails; the first failure is returned.
fn restore() -> Result<(), Error> {
    if !ACTIVE.swap(false, Ordering::SeqCst) {
        return Ok(());
    }
    let mut out = io::stdout();
    let show = execute!(out, Show);
    // Bracketed paste may never have been on (a legacy console): failing to
    // turn it off is not a failure.
    let _ = execute!(out, DisableBracketedPaste);
    let steps = [
        show,
        execute!(out, LeaveAlternateScreen),
        disable_raw_mode(),
    ];
    steps
        .into_iter()
        .collect::<io::Result<()>>()
        .map_err(io_err)
}

/// Gives the real terminal back before a panic's message is printed, then
/// runs the hook that was there before. Installing it again does nothing.
pub fn install_panic_restore() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = restore();
            previous(info);
        }));
    });
}

/// Draws `app`, waits for the next input, hands it to the app, and acts on
/// what the app asks for, until `act` says to stop. `next` returns `None`
/// when no input came in time. The screen is drawn again after every input;
/// after commands and `set`, which run in the normal terminal, it is drawn
/// afresh from a cleared screen.
pub fn event_loop<B: Backend>(
    terminal: &mut Terminal<B>,
    app: &mut App,
    next: &mut dyn FnMut() -> Result<Option<Input>, Error>,
    act: &mut dyn FnMut(&mut App, Request) -> Result<bool, Error>,
) -> Result<(), Error> {
    loop {
        terminal
            .draw(|frame| view::draw(frame, app))
            .map_err(backend_err)?;
        let input = loop {
            if let Some(input) = next()? {
                break input;
            }
        };
        let Some(request) = app.key(input) else {
            continue;
        };
        let elsewhere = matches!(request, Request::Commands(_) | Request::Set { .. });
        if !act(app, request)? {
            return Ok(());
        }
        if elsewhere {
            terminal.clear().map_err(backend_err)?;
        }
    }
}

pub(crate) fn io_err(source: io::Error) -> Error {
    Error::Io {
        path: "the terminal".into(),
        source,
    }
}

fn backend_err(e: impl std::fmt::Display) -> Error {
    io_err(io::Error::other(e.to_string()))
}
