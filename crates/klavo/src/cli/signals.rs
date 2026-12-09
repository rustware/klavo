//! Staying alive while a child runs. Ctrl-C reaches every process in the
//! terminal's foreground group (on Windows: attached to the console), so the
//! child gets it anyway; Klavo must outlive it to return the child's exit
//! code, or to wipe `edit`'s temp file.

/// Which signals to hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// `run`: Ctrl-C and Ctrl-\, which the child also gets.
    Run,
    /// `edit`: also hang-up and terminate, so the temp file is always wiped.
    Edit,
}

/// While alive, the held signals only set a flag. A handler, not "ignore":
/// a child starts with the default action, as handlers don't survive `exec`
/// (and console handlers aren't inherited on Windows).
pub struct Held {
    #[cfg(unix)]
    flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(unix)]
    ids: Vec<signal_hook::SigId>,
}

#[cfg(unix)]
pub fn hold(which: Hold) -> Held {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    let signals: &[i32] = match which {
        Hold::Run => &[SIGINT, SIGQUIT],
        Hold::Edit => &[SIGINT, SIGQUIT, SIGHUP, SIGTERM],
    };
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ids = signals
        .iter()
        .filter_map(|&sig| signal_hook::flag::register(sig, flag.clone()).ok())
        .collect();
    Held { flag, ids }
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
    }
}

#[cfg(windows)]
mod console {
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

    pub static RECEIVED: AtomicBool = AtomicBool::new(false);

    /// Every console event (Ctrl-C, Ctrl-Break, closing the window) is
    /// handled by noting it; the child, attached to the same console, gets
    /// it too.
    unsafe extern "system" fn note(_event: u32) -> windows_sys::core::BOOL {
        RECEIVED.store(true, Ordering::SeqCst);
        1
    }

    pub fn add() {
        RECEIVED.store(false, Ordering::SeqCst);
        // SAFETY: registers a function that only stores to a static atomic.
        unsafe {
            SetConsoleCtrlHandler(Some(note), 1);
        }
    }

    pub fn remove() {
        // SAFETY: removes the handler `add` registered.
        unsafe {
            SetConsoleCtrlHandler(Some(note), 0);
        }
    }
}

#[cfg(windows)]
pub fn hold(_which: Hold) -> Held {
    console::add();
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
