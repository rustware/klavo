//! Staying alive while a child runs. Ctrl-C reaches every process in the
//! terminal's foreground group (on Windows: attached to the console), so the
//! child gets it anyway; Klavo must outlive it to return the child's exit
//! code, or to wipe `edit`'s temp file.

/// Which signals to hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// `run`: Ctrl-C and Ctrl-\, which the child also gets.
    Run,
    /// `edit` and the full-screen view: also hang-up and terminate, so the
    /// temp file is always wiped.
    Edit,
}

/// While alive, the held signals only set a flag. A handler, not "ignore":
/// a child starts with the default action, as handlers don't survive `exec`
/// (and console handlers aren't inherited on Windows). Once no guard holds
/// a signal any more, it acts as it did before the first guard.
pub struct Held {
    #[cfg(unix)]
    flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(unix)]
    ids: Vec<signal_hook::SigId>,
    #[cfg(unix)]
    signals: &'static [i32],
}

/// Per signal: whether its default action runs (no guard holds it), and how
/// many guards hold it.
#[cfg(unix)]
struct Defaults {
    signal: i32,
    on: std::sync::Arc<std::sync::atomic::AtomicBool>,
    holders: usize,
}

/// signal-hook keeps its handler installed for good once it has one; with
/// no action left it would do nothing, so a signal would be ignored. Each
/// signal Klavo ever holds therefore gets an action that performs the
/// default, enabled whenever no guard holds the signal.
#[cfg(unix)]
static DEFAULTS: std::sync::Mutex<Vec<Defaults>> = std::sync::Mutex::new(Vec::new());

#[cfg(unix)]
fn defaults() -> std::sync::MutexGuard<'static, Vec<Defaults>> {
    DEFAULTS.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(unix)]
pub fn hold(which: Hold) -> Held {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let signals: &'static [i32] = match which {
        Hold::Run => &[SIGINT, SIGQUIT],
        Hold::Edit => &[SIGINT, SIGQUIT, SIGHUP, SIGTERM],
    };
    {
        let mut all = defaults();
        for &signal in signals {
            let i = match all.iter().position(|d| d.signal == signal) {
                Some(i) => i,
                None => {
                    let on = Arc::new(AtomicBool::new(true));
                    // Fails only for signals that can't be caught at all.
                    let _ = signal_hook::flag::register_conditional_default(signal, on.clone());
                    all.push(Defaults {
                        signal,
                        on,
                        holders: 0,
                    });
                    all.len() - 1
                }
            };
            all[i].holders += 1;
            all[i].on.store(false, Ordering::SeqCst);
        }
    }
    let flag = Arc::new(AtomicBool::new(false));
    let ids = signals
        .iter()
        .filter_map(|&sig| signal_hook::flag::register(sig, flag.clone()).ok())
        .collect();
    Held { flag, ids, signals }
}

#[cfg(unix)]
impl Held {
    /// Whether a held signal arrived.
    pub fn received(&self) -> bool {
        self.flag.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(unix)]
impl Drop for Held {
    fn drop(&mut self) {
        for id in self.ids.drain(..) {
            signal_hook::low_level::unregister(id);
        }
        let mut all = defaults();
        for d in all.iter_mut().filter(|d| self.signals.contains(&d.signal)) {
            d.holders = d.holders.saturating_sub(1);
            if d.holders == 0 {
                d.on.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }
}

/// Windows console events, by their numbers in `wincon.h`.
pub mod console_event {
    pub const CTRL_C: u32 = 0;
    pub const CTRL_BREAK: u32 = 1;
    pub const CLOSE: u32 = 2;
    pub const LOGOFF: u32 = 5;
    pub const SHUTDOWN: u32 = 6;
}

/// Whether Windows ends the process as soon as the console handler returns
/// from `event`: the console window closing, logging off, shutting down.
/// Ctrl-C and Ctrl-Break only ask.
pub fn ends_process(event: u32) -> bool {
    use console_event::{CLOSE, LOGOFF, SHUTDOWN};
    matches!(event, CLOSE | LOGOFF | SHUTDOWN)
}

#[cfg(windows)]
mod console {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    };

    const _: () = {
        use super::console_event as e;
        assert!(CTRL_C_EVENT == e::CTRL_C && CTRL_BREAK_EVENT == e::CTRL_BREAK);
        assert!(CTRL_CLOSE_EVENT == e::CLOSE && CTRL_LOGOFF_EVENT == e::LOGOFF);
        assert!(CTRL_SHUTDOWN_EVENT == e::SHUTDOWN);
    };

    pub static RECEIVED: AtomicBool = AtomicBool::new(false);
    /// Whether `edit` holds the console events.
    pub static EDIT: AtomicBool = AtomicBool::new(false);
    /// What wipes `edit`'s temp copy, while there is one.
    pub static ON_CLOSE: Mutex<Option<Box<dyn FnOnce() + Send>>> = Mutex::new(None);

    /// Ctrl-C and Ctrl-Break are only noted; the child, attached to the
    /// same console, gets them too. Closing the console, logging off and
    /// shutting down end the process once this returns, so during `edit`
    /// the temp copy is wiped first, here.
    unsafe extern "system" fn note(event: u32) -> windows_sys::core::BOOL {
        RECEIVED.store(true, Ordering::SeqCst);
        if super::ends_process(event) && EDIT.load(Ordering::SeqCst) {
            let wipe = ON_CLOSE.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(wipe) = wipe {
                wipe();
            }
        }
        1
    }

    pub fn add(edit: bool) {
        RECEIVED.store(false, Ordering::SeqCst);
        EDIT.store(edit, Ordering::SeqCst);
        // SAFETY: registers a function that only touches statics.
        unsafe {
            SetConsoleCtrlHandler(Some(note), 1);
        }
    }

    pub fn remove() {
        // SAFETY: removes the handler `add` registered.
        unsafe {
            SetConsoleCtrlHandler(Some(note), 0);
        }
        EDIT.store(false, Ordering::SeqCst);
    }
}

/// While `edit` holds the console events, `wipe` runs if the console
/// closes, the user logs off or Windows shuts down, before the process ends.
#[cfg(windows)]
pub fn on_close(wipe: Box<dyn FnOnce() + Send>) {
    *console::ON_CLOSE.lock().unwrap_or_else(|e| e.into_inner()) = Some(wipe);
}

/// Forgets what [`on_close`] registered.
#[cfg(windows)]
pub fn clear_on_close() {
    console::ON_CLOSE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
}

#[cfg(windows)]
pub fn hold(which: Hold) -> Held {
    console::add(which == Hold::Edit);
    Held {}
}

#[cfg(windows)]
impl Held {
    /// Whether a console event arrived.
    pub fn received(&self) -> bool {
        console::RECEIVED.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(windows)]
impl Drop for Held {
    fn drop(&mut self) {
        console::remove();
    }
}

#[cfg(not(any(unix, windows)))]
pub fn hold(_which: Hold) -> Held {
    Held {}
}

#[cfg(not(any(unix, windows)))]
impl Held {
    pub fn received(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_logging_off_and_shutting_down_end_the_process() {
        use console_event::*;
        for event in [CLOSE, LOGOFF, SHUTDOWN] {
            assert!(ends_process(event), "{event}");
        }
        for event in [CTRL_C, CTRL_BREAK, 3, 4, 7] {
            assert!(!ends_process(event), "{event}");
        }
    }
}
