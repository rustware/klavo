//! Holding signals while a child runs, and giving them back afterwards.
#![cfg(unix)]

use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::time::Duration;

use klavo::cli::signals::{Hold, hold};
use signal_hook::consts::SIGTERM;

/// Run by `a_dropped_guard_gives_signals_their_default_action_back` in a
/// process of its own: a held SIGTERM is only noted, and after the guard is
/// dropped SIGTERM ends the process as if no guard had ever existed.
#[test]
fn signals_child() {
    if std::env::var_os("KLAVO_TEST_SIGNALS_CHILD").is_none() {
        return;
    }
    drop(hold(Hold::Edit));
    let held = hold(Hold::Run);
    let again = hold(Hold::Edit);
    signal_hook::low_level::raise(SIGTERM).unwrap();
    if !again.received() {
        std::process::exit(3);
    }
    drop(again);
    drop(held);
    signal_hook::low_level::raise(SIGTERM).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    std::process::exit(0);
}

#[test]
fn a_dropped_guard_gives_signals_their_default_action_back() {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "signals_child", "--nocapture"])
        .env("KLAVO_TEST_SIGNALS_CHILD", "1")
        .status()
        .unwrap();
    assert_eq!(status.signal(), Some(SIGTERM), "{status:?}");
}
