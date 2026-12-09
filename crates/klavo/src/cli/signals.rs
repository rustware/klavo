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
