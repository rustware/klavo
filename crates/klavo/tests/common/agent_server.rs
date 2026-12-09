//! A [`FakeAgent`] served on a Unix socket, for tests that run the binary
//! and point `SSH_AUTH_SOCK` at it.

use super::fake_agent::FakeAgent;
use klavo::agent::Transport;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The socket lives as long as this value; the serving thread ends with the
/// test process.
pub struct AgentServer {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl AgentServer {
    /// Serves `agent` from a background thread, one thread per connection.
    pub fn start(agent: FakeAgent) -> AgentServer {
        // Socket paths are short on macOS (104 bytes): keep the name short.
        let dir = tempfile::Builder::new().prefix("ka").tempdir().unwrap();
        let path = dir.path().join("a.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let agent = Arc::new(Mutex::new(agent));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let agent = agent.clone();
                std::thread::spawn(move || serve(stream, &agent));
            }
        });
        AgentServer { _dir: dir, path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Answers length-prefixed requests until the client hangs up.
fn serve(mut stream: UnixStream, agent: &Mutex<FakeAgent>) {
    loop {
        let mut len = [0u8; 4];
        if stream.read_exact(&mut len).is_err() {
            return;
        }
        let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
        if stream.read_exact(&mut body).is_err() {
            return;
        }
        let answer = agent.lock().unwrap().round_trip(&body).unwrap();
        let mut msg = (answer.len() as u32).to_be_bytes().to_vec();
        msg.extend_from_slice(&answer);
        if stream.write_all(&msg).is_err() {
            return;
        }
    }
}
