mod common;

use klavo::agent::AgentKind;
use klavo::agent::discover::{Candidate, Os, candidates, pipe_owner_trusted};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const ONEPASSWORD_MAC: &str = "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock";

fn touch(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"").unwrap();
}

fn kinds(c: &[Candidate]) -> Vec<AgentKind> {
    c.iter().map(|c| c.kind).collect()
}

fn env(sock: Option<PathBuf>) -> impl Fn(&str) -> Option<OsString> {
    move |name| match name {
        "SSH_AUTH_SOCK" => sock.clone().map(PathBuf::into_os_string),
        _ => None,
    }
}

#[test]
fn macos_order() {
    let home = common::temp_dir("macos-order");
    touch(&home.join(ONEPASSWORD_MAC));
    touch(&home.join(".bitwarden-ssh-agent.sock"));
    let found = candidates(Os::MacOs, &env(Some("/x/env.sock".into())), Some(&home));
    assert_eq!(
        kinds(&found),
        [AgentKind::OnePassword, AgentKind::Bitwarden]
    );
    assert_eq!(found[0].location, home.join(ONEPASSWORD_MAC));
}

#[test]
fn bitwarden_app_store_path_on_macos() {
    let home = common::temp_dir("bitwarden-mas");
    let p = home.join("Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock");
    touch(&p);
    let found = candidates(Os::MacOs, &env(None), Some(&home));
    assert_eq!(kinds(&found), [AgentKind::Bitwarden]);
    assert_eq!(found[0].location, p);
}

#[test]
fn env_socket_first_when_present() {
    let home = common::temp_dir("env-first");
    let sock = home.join("env.sock");
    touch(&sock);
    touch(&home.join(".bitwarden-ssh-agent.sock"));
    let found = candidates(Os::Linux, &env(Some(sock.clone())), Some(&home));
    assert_eq!(kinds(&found), [AgentKind::EnvSocket, AgentKind::Bitwarden]);
    assert_eq!(found[0].location, sock);
}

#[cfg(unix)]
#[test]
fn env_socket_same_as_1password_is_listed_once() {
    let home = common::temp_dir("env-1p");
    let real = home.join(ONEPASSWORD_MAC);
    touch(&real);
    let link = home.join("link.sock");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let found = candidates(Os::MacOs, &env(Some(link.clone())), Some(&home));
    assert_eq!(kinds(&found), [AgentKind::EnvSocket]);
    assert_eq!(found[0].location, link);
}

#[test]
fn linux_paths() {
    let home = common::temp_dir("linux");
    touch(&home.join(".1password/agent.sock"));
    touch(&home.join(ONEPASSWORD_MAC));
    let found = candidates(Os::Linux, &env(None), Some(&home));
    assert_eq!(kinds(&found), [AgentKind::OnePassword]);
    assert_eq!(found[0].location, home.join(".1password/agent.sock"));
}

#[test]
fn windows_has_pipe() {
    let found = candidates(Os::Windows, &env(None), None);
    assert_eq!(kinds(&found), [AgentKind::WindowsPipe]);
    assert_eq!(
        found[0].location,
        PathBuf::from(r"\\.\pipe\openssh-ssh-agent")
    );
}

#[test]
fn pipe_owners_klavo_trusts() {
    let me = "S-1-5-21-1-2-3-1001";
    assert!(pipe_owner_trusted(me, me));
    assert!(pipe_owner_trusted("S-1-5-18", me));
    assert!(pipe_owner_trusted("S-1-5-32-544", me));
    assert!(!pipe_owner_trusted("S-1-5-21-1-2-3-1002", me));
    assert!(!pipe_owner_trusted("S-1-1-0", me));
    assert!(!pipe_owner_trusted("", me));
}

#[cfg(unix)]
#[test]
fn unix_socket_round_trip() {
    use common::fake_agent::{FakeAgent, fixture_key};
    use klavo::agent::Transport;
    use klavo::agent::discover::connect;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let dir = common::temp_dir("sock");
    let path = dir.join("a.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        let mut fake = FakeAgent::new(vec![fixture_key()]);
        let (mut s, _) = listener.accept().unwrap();
        loop {
            let mut len = [0u8; 4];
            if s.read_exact(&mut len).is_err() {
                return;
            }
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut body).unwrap();
            let reply = fake.round_trip(&body).unwrap();
            s.write_all(&(reply.len() as u32).to_be_bytes()).unwrap();
            s.write_all(&reply).unwrap();
        }
    });
    let mut agent = connect(&Candidate {
        kind: AgentKind::EnvSocket,
        location: path,
    })
    .unwrap();
    let keys = agent.keys().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].comment, "TEST ONLY - protects nothing");
    assert_eq!(agent.sign(&keys[0], b"x").unwrap().len(), 4 + 11 + 4 + 64);
}
