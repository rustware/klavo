//! Where SSH agents live, per operating system, and connecting to them.

use super::{Agent, AgentKind};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The operating systems Klavo knows agent locations for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    MacOs,
    Linux,
    Windows,
}

impl Os {
    /// The OS Klavo is running on (other Unixes count as Linux).
    pub fn current() -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::MacOs
        } else {
            Os::Linux
        }
    }
}

/// A place an agent may be listening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub kind: AgentKind,
    pub location: PathBuf,
}

/// An agent that exists but couldn't be reached.
#[derive(Clone, Debug)]
pub struct Unreachable {
    pub kind: AgentKind,
    pub location: String,
    pub reason: String,
}

const WINDOWS_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

fn is_pipe(p: &Path) -> bool {
    p.to_string_lossy().starts_with(r"\\.\pipe\")
}

/// The agents to try, in order: `SSH_AUTH_SOCK`, 1Password, Bitwarden, and
/// on Windows the OpenSSH pipe. Only locations that exist are returned (pipes
/// are always kept), each place once even when reached by two paths.
pub fn candidates(
    os: Os,
    var: &dyn Fn(&str) -> Option<OsString>,
    home: Option<&Path>,
) -> Vec<Candidate> {
    let mut all = Vec::new();
    if let Some(sock) = var("SSH_AUTH_SOCK").filter(|s| !s.is_empty()) {
        all.push((AgentKind::EnvSocket, PathBuf::from(sock)));
    }
    if let Some(home) = home {
        match os {
            Os::MacOs => {
                all.push((
                    AgentKind::OnePassword,
                    home.join("Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"),
                ));
                all.push((AgentKind::Bitwarden, home.join(".bitwarden-ssh-agent.sock")));
                all.push((
                    AgentKind::Bitwarden,
                    home.join(
                        "Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock",
                    ),
                ));
            }
            Os::Linux => {
                all.push((AgentKind::OnePassword, home.join(".1password/agent.sock")));
                all.push((AgentKind::Bitwarden, home.join(".bitwarden-ssh-agent.sock")));
            }
            Os::Windows => {}
        }
    }
    if os == Os::Windows {
        all.push((AgentKind::WindowsPipe, PathBuf::from(WINDOWS_PIPE)));
    }

    let mut seen: Vec<PathBuf> = Vec::new();
    let mut found = Vec::new();
    for (kind, location) in all {
        if !is_pipe(&location) && !location.exists() {
            continue;
        }
        let key = std::fs::canonicalize(&location).unwrap_or_else(|_| location.clone());
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        found.push(Candidate { kind, location });
    }
    found
}

/// Connects to one agent.
pub fn connect(c: &Candidate) -> std::io::Result<Agent> {
    let location = c.location.to_string_lossy().into_owned();
    #[cfg(windows)]
    if is_pipe(&c.location) {
        let pipe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&c.location)?;
        return Ok(Agent::new(
            c.kind,
            location,
            Box::new(super::stream::StreamTransport(pipe)),
        ));
    }
    #[cfg(unix)]
    {
        let stream = std::os::unix::net::UnixStream::connect(&c.location)?;
        Ok(Agent::new(
            c.kind,
            location,
            Box::new(super::stream::UnixTransport(stream)),
        ))
    }
    #[cfg(not(unix))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("{location} isn't a named pipe"),
        ))
    }
}

/// The home directory, from `HOME` (or `USERPROFILE` on Windows).
pub fn home_dir(os: Os, var: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let name = if os == Os::Windows {
        "USERPROFILE"
    } else {
        "HOME"
    };
    var(name).filter(|h| !h.is_empty()).map(PathBuf::from)
}

/// Every agent that can be reached on this machine, and those that exist but
/// can't. Agents that vanished in between are skipped.
pub fn connect_all() -> (Vec<Agent>, Vec<Unreachable>) {
    let os = Os::current();
    let var = |name: &str| std::env::var_os(name);
    let home = home_dir(os, &var);
    let mut agents = Vec::new();
    let mut unreachable = Vec::new();
    for c in candidates(os, &var, home.as_deref()) {
        match connect(&c) {
            Ok(a) => agents.push(a),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => unreachable.push(Unreachable {
                kind: c.kind,
                location: c.location.to_string_lossy().into_owned(),
                reason: e.to_string(),
            }),
        }
    }
    (agents, unreachable)
}
