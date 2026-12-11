//! The full-screen view that plain `klavo` opens.

pub mod app;
pub mod runner;
pub mod screen;
pub mod view;

use std::cell::RefCell;
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyEventKind};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use self::app::{App, Input, Loaded, Request};
use self::screen::{Crossterm, Guard};
use super::signals::{self, Held, Hold};
use super::{io_err, prompt, you_line};
use crate::Error;
use crate::ops::{self, Ctx};
use crate::term::clean_line;

/// How long the view waits for input before it checks for a signal again.
const WAIT: Duration = Duration::from_millis(100);

/// Opens the full-screen view and runs it until the person quits; 0 then.
///
/// While the view is up, a hang-up, terminate, interrupt or quit signal only
/// ends the view, so the terminal is given back before Klavo exits. Commands
/// run in the normal terminal, with signals acting as they do for that command.
pub fn run(ctx: &mut Ctx) -> Result<i32, Error> {
    screen::install_panic_restore();
    // The view's paths are relative to the folder that holds `.sops.yaml`.
    let cwd = ctx.ws.config_dir.clone();
    let color = std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    let (you, loaded) = look(ctx);
    let mut app = App::new(repo_name(&cwd), you, loaded, color);
    if !ctx.ws.in_git {
        app = app.without_git();
    }

    // Declared in this order so they drop in reverse: the terminal is given
    // back while the signals are still held.
    let held: RefCell<Option<Held>> = RefCell::new(Some(signals::hold(Hold::Edit)));
    let mut screen = Guard::new(Crossterm)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout())).map_err(io_err)?;

    let mut last = Instant::now();
    let mut next = || -> Result<Option<Input>, Error> {
        if held.borrow().as_ref().is_some_and(Held::received) {
            return Err(Error::Cancelled);
        }
        // A hung-up terminal is an error here, which ends the view.
        if !prompt::wait_event(WAIT)? {
            return Ok(None);
        }
        let now = Instant::now();
        Ok(match crossterm::event::read().map_err(io_err)? {
            Event::Key(event) if event.kind != KeyEventKind::Release => {
                let gap = now - last;
                last = now;
                Some(Input::Key { event, gap })
            }
            Event::Paste(text) => {
                last = now;
                Some(Input::Paste(text))
            }
            Event::Resize(..) => Some(Input::Resize),
            _ => None,
        })
    };
    let mut act = |app: &mut App, request: Request| -> Result<bool, Error> {
        match request {
            Request::Quit => Ok(false),
            Request::Reload => {
                reload(ctx, app);
                Ok(true)
            }
            request => {
                if held.borrow().as_ref().is_some_and(Held::received) {
                    return Err(Error::Cancelled);
                }
                screen.leave()?;
                held.borrow_mut().take();
                let mut gone = false;
                runner::perform(ctx, request, &cwd, &mut || gone = !pause());
                if gone {
                    return Ok(false);
                }
                *held.borrow_mut() = Some(signals::hold(Hold::Edit));
                screen.enter()?;
                drop_typed_ahead()?;
                reload(ctx, app);
                Ok(true)
            }
        }
    };
    screen::event_loop(&mut terminal, &mut app, &mut next, &mut act)?;
    Ok(0)
}

/// Waits for Enter in the normal terminal; `false` if input has ended.
fn pause() -> bool {
    let mut out = io::stdout();
    let _ = write!(out, "Press Enter to return to Klavo.");
    let _ = out.flush();
    let mut line = String::new();
    matches!(io::stdin().read_line(&mut line), Ok(n) if n > 0)
}

/// Drops what was typed while the command ran or after Enter: it was meant
/// for the normal terminal, not as keys for the view.
fn drop_typed_ahead() -> Result<(), Error> {
    while prompt::wait_event(Duration::ZERO)? {
        crossterm::event::read().map_err(io_err)?;
    }
    Ok(())
}

/// What the view shows: who you are, and the repository's status.
fn look(ctx: &mut Ctx) -> (String, Loaded) {
    match ops::status(ctx) {
        Ok(st) => (you_line(ctx, &st), Loaded::Ready(st)),
        Err(e) => {
            let loaded = Loaded::from_error(&e);
            let you = match loaded {
                Loaded::NoSopsYaml => "unknown: this repository has no .sops.yaml yet",
                Loaded::NoKlavoSection => "unknown: this .sops.yaml isn't set up for Klavo yet",
                _ => "unknown: Klavo couldn't read the repository",
            };
            (you.into(), loaded)
        }
    }
}

fn reload(ctx: &mut Ctx, app: &mut App) {
    let (you, loaded) = look(ctx);
    app.reload(you, loaded);
}

/// The name of the folder that holds `.sops.yaml`, safe to show.
fn repo_name(dir: &Path) -> String {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| dir.display().to_string());
    clean_line(&name).into_owned()
}
