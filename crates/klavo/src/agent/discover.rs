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
        let key = dunce::canonicalize(&location).unwrap_or_else(|_| location.clone());
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        found.push(Candidate { kind, location });
    }
    found
}

/// LocalSystem, the account Windows services such as OpenSSH's agent run as.
const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
/// The Administrators group, which owns what elevated programs create.
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// Whether a named pipe whose owner has the SID `owner` may be used by the
/// user whose SID is `me`: only the user's own pipes, LocalSystem's and the
/// Administrators group's are. Another local user could otherwise serve a
/// pipe under the agent's name and offer keys of their choosing. SIDs are
/// compared as text, in their `S-1-…` form.
pub fn pipe_owner_trusted(owner: &str, me: &str) -> bool {
    owner == me || owner == LOCAL_SYSTEM_SID || owner == ADMINISTRATORS_SID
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
        let trusted = match (pipe_owner(&pipe), current_user_sid()) {
            (Ok(owner), Ok(me)) => pipe_owner_trusted(&owner, &me),
            _ => false,
        };
        if !trusted {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "it is served by a program of another user, so Klavo doesn't use it",
            ));
        }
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

/// The SID of the account that owns an open named pipe, as text.
#[cfg(windows)]
fn pipe_owner(pipe: &std::fs::File) -> std::io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    let mut owner: PSID = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: the handle is open for the whole call; `owner` and
    // `descriptor` are writable, and the parts not asked for are null.
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    // `owner` points into `descriptor`, so it is read before that is freed.
    let sid = sid_text(owner);
    // SAFETY: `descriptor` was allocated by `GetSecurityInfo` and is freed once.
    unsafe { LocalFree(descriptor) };
    sid
}

/// The SID of the user this process runs as, as text.
#[cfg(windows)]
fn current_user_sid() -> std::io::Result<String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut raw = std::ptr::null_mut();
    // SAFETY: the current-process pseudo handle is always valid, and `raw`
    // is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a token handle just opened and owned by nothing else,
    // so it is closed exactly once, when `token` drops.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut len = 0u32;
    // SAFETY: a null buffer of length 0 only asks for the size it needs.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut len,
        )
    };
    if len == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // u64s keep the buffer aligned for the pointer inside `TOKEN_USER`.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buf` is writable and at least `len` bytes long.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `buf` starts with an aligned
    // `TOKEN_USER` whose SID points into `buf`, which outlives this use.
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    sid_text(user.User.Sid)
}

/// A SID in its `S-1-…` text form.
#[cfg(windows)]
fn sid_text(sid: windows_sys::Win32::Security::PSID) -> std::io::Result<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    let mut wide: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: the caller passes a valid SID, and `wide` is writable.
    if unsafe { ConvertSidToStringSidW(sid, &mut wide) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut len = 0;
    // SAFETY: on success `wide` is a nul-terminated string.
    while unsafe { *wide.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the `len` units before the nul are initialized.
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(wide, len) });
    // SAFETY: `wide` was allocated by `ConvertSidToStringSidW` and is freed once.
    unsafe { LocalFree(wide.cast()) };
    Ok(text)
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

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn own_pipe_is_trusted() -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE};

        let name = format!(r"\\.\pipe\klavo-test-{}", std::process::id());
        let wide: Vec<u16> = std::ffi::OsStr::new(&name)
            .encode_wide()
            .chain(Some(0))
            .collect();
        // SAFETY: `wide` is a nul-terminated name, and null security
        // attributes give the pipe the default descriptor.
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE,
                1,
                0,
                0,
                0,
                std::ptr::null(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw` is a pipe handle just created and owned by nothing
        // else, so it is closed once, when `_server` drops.
        let _server = unsafe { OwnedHandle::from_raw_handle(raw) };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)?;
        // An elevated runner's pipes belong to Administrators, which is
        // trusted as well.
        assert!(pipe_owner_trusted(
            &pipe_owner(&file)?,
            &current_user_sid()?
        ));
        Ok(())
    }
}
