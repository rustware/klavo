//! Agents over a byte stream: a Unix socket or a Windows named pipe. Each
//! message is prefixed with its length as a `uint32`.

use super::{Transport, wire};
use std::io::{self, Read, Write};

/// One request and its answer over a stream, with length prefixes.
pub fn framed_round_trip<S: Read + Write>(stream: &mut S, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut msg = Vec::with_capacity(4 + request.len());
    wire::put_u32(&mut msg, request.len() as u32);
    msg.extend_from_slice(request);
    stream.write_all(&msg)?;
    stream.flush()?;
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > wire::MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the agent's answer is too long",
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// Any stream, with no timeouts.
pub struct StreamTransport<S: Read + Write + Send>(pub S);

impl<S: Read + Write + Send> Transport for StreamTransport<S> {
    fn round_trip(&mut self, request: &[u8]) -> io::Result<Vec<u8>> {
        framed_round_trip(&mut self.0, request)
    }
}

/// A Unix socket. Listing keys gives up after 10 seconds; signing waits as
/// long as the person takes to approve.
#[cfg(unix)]
pub struct UnixTransport(pub std::os::unix::net::UnixStream);

#[cfg(unix)]
impl Transport for UnixTransport {
    fn round_trip(&mut self, request: &[u8]) -> io::Result<Vec<u8>> {
        let timeout = match request.first() {
            Some(&wire::SIGN_REQUEST) => None,
            _ => Some(std::time::Duration::from_secs(10)),
        };
        self.0.set_read_timeout(timeout)?;
        framed_round_trip(&mut self.0, request)
    }
}
