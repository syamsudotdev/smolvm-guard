//! The decider prelude of smolvm mediated egress, protocol version 2.
//!
//! `smolvm_protocol::mediated_egress::FlowPrelude::read_from` parses and
//! authenticates it; this module adapts it to an async socket and to log
//! reason codes.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use smolvm_protocol::mediated_egress::{FlowPrelude, TOKEN_LEN};
use tokio::net::TcpStream;

/// One guest TCP flow, as smolvm attests it.
#[derive(Clone, Debug)]
pub struct Flow {
    /// Hex launch identity, as smolvm reports `mediationMachineId`.
    pub machine_id: String,
    /// Hex parent identity; all zero for a root launch.
    pub parent_id: String,
    pub destination: SocketAddr,
    /// First guest bytes. On redirect smolvm does not send them again.
    pub initial_bytes: Vec<u8>,
}

impl From<FlowPrelude> for Flow {
    fn from(prelude: FlowPrelude) -> Self {
        Self {
            machine_id: hex(&prelude.machine_id),
            parent_id: hex(&prelude.parent_id),
            destination: prelude.destination,
            initial_bytes: prelude.initial_bytes,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse one prelude from `bytes`; the error is a log reason code.
pub fn parse(bytes: &[u8], token: &[u8; TOKEN_LEN]) -> Result<Flow, String> {
    FlowPrelude::read_from(bytes, token)
        .map(Flow::from)
        .map_err(|error| reason(&error).to_string())
}

/// Read one prelude from a decider connection. The protocol crate reads
/// synchronously, so the socket is blocking for the read only, with a bound.
pub async fn read(
    stream: TcpStream,
    token: [u8; TOKEN_LEN],
    timeout: Duration,
) -> io::Result<(TcpStream, Result<Flow, &'static str>)> {
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(timeout))?;
    let (stream, result) = tokio::task::spawn_blocking(move || {
        let result = FlowPrelude::read_from(&stream, &token);
        (stream, result)
    })
    .await
    .map_err(io::Error::other)?;
    stream.set_read_timeout(None)?;
    stream.set_nonblocking(true)?;
    let flow = result.map(Flow::from).map_err(|error| reason(&error));
    Ok((TcpStream::from_std(stream)?, flow))
}

/// Map a `read_from` error to a stable reason code. The messages are those of
/// smolvm-protocol 1.40.6 `mediated_egress.rs`.
fn reason(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => return "prelude_truncated",
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => return "prelude_timeout",
        _ => {}
    }
    match error.to_string().as_str() {
        "flow prelude rejected" => "prelude_rejected",
        "missing machine identity" => "missing_machine_id",
        "invalid IP family" => "invalid_ip_family",
        "initial payload too large" => "payload_too_large",
        _ => "prelude_error",
    }
}

/// Parse the decider token: 64 hex digits, not all zero (smolvm refuses a
/// zero token in `validate_external_interceptor`).
pub fn parse_token_hex(text: &str) -> Result<[u8; TOKEN_LEN], String> {
    let text = text.trim();
    if text.len() != TOKEN_LEN * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the token must be 64 hex digits".into());
    }
    let mut token = [0u8; TOKEN_LEN];
    for (i, byte) in token.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    if token == [0; TOKEN_LEN] {
        return Err("the token must not be all zero".into());
    }
    Ok(token)
}
