//! Client side: credential discovery (§2.3) and a blocking request/response connection.

use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use stage_core::error::{ErrorCode, Phase, StageError};
use stage_platform::line_reader::{read_capped_line, CappedLine};
use stage_platform::process::ProcessIdentity;
use stage_platform::{store, unix};

use crate::limits;
use crate::token::DriverToken;
use crate::wire;

const READY_FILE: &str = "ready.json";

pub struct Credentials {
    pub run_id: String,
    pub pid: u32,
    pub start_identity: String,
    pub token: DriverToken,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    schema_version: u32,
    run_id: String,
    protocol: ProtocolRange,
    pid: u32,
    start_identity: String,
    euid: u32,
    socket: SocketId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtocolRange {
    min: u64,
    max: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SocketId {
    dev: u64,
    ino: u64,
}

fn peer_denied(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::PolicyPeerDenied, Phase::Preflight, message)
}

fn not_up(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::SessionNotUp, Phase::Preflight, message)
}

/// Validate the driver dir and token file, then read `ready.json` and the token. Nothing is
/// sent anywhere; every refusal here happens before a connection exists.
pub fn read_credentials(
    sock: &Path,
    token_file: &Path,
    euid: u32,
) -> Result<Credentials, StageError> {
    let dir = sock
        .parent()
        .filter(|dir| token_file.parent() == Some(*dir))
        .ok_or_else(|| peer_denied("driver socket and token must live in one directory"))?;
    match std::fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(not_up("the driver directory does not exist"))
        }
        Err(error) => return Err(peer_denied(format!("stat driver directory: {error}"))),
    }
    store::verify_private_dir(dir)
        .map_err(|error| peer_denied(format!("driver directory refused: {}", error.message)))?;
    if matches!(std::fs::symlink_metadata(dir.join(READY_FILE)), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(not_up("the driver agent has not finished starting"));
    }
    let ready_text = unix::read_private_secret_file_single_link(&dir.join(READY_FILE), euid)
        .map_err(|error| peer_denied(format!("ready file refused: {}", error.message)))?;
    let ready: Ready = serde_json::from_str(&ready_text)
        .map_err(|error| peer_denied(format!("ready file is malformed: {error}")))?;
    if ready.schema_version != crate::agent::READY_SCHEMA_VERSION
        || ready.euid != euid
        || ready.protocol.min > ready.protocol.max
        || ready.pid == 0
        || (ready.socket.dev, ready.socket.ino) == (0, 0)
    {
        return Err(peer_denied(
            "ready file does not describe an agent of this user",
        ));
    }
    let text = unix::read_private_secret_file_single_link(token_file, euid)
        .map_err(|error| peer_denied(format!("token file refused: {}", error.message)))?;
    let bound = unix::socket_identity(sock)
        .map_err(|error| peer_denied(format!("driver socket refused: {}", error.message)))?
        .ok_or_else(|| not_up("the driver socket does not exist"))?;
    if (bound.dev, bound.ino) != (ready.socket.dev, ready.socket.ino) || bound.uid != euid {
        return Err(peer_denied(
            "the socket is not the one the agent bound (ready.json mismatch)",
        ));
    }
    let token = DriverToken::parse_file_text(&text).ok_or_else(|| {
        peer_denied("token file is not 64 lowercase hex characters and a newline")
    })?;
    Ok(Credentials {
        run_id: ready.run_id,
        pid: ready.pid,
        start_identity: ready.start_identity,
        token,
    })
}

/// The negotiated version must lie inside the range this client offered.
pub fn accept_protocol(negotiated: u64, offered: (u64, u64)) -> Result<u64, StageError> {
    if (offered.0..=offered.1).contains(&negotiated) {
        Ok(negotiated)
    } else {
        Err(peer_denied(format!(
            "agent negotiated protocol {negotiated} outside the offered {}..={}",
            offered.0, offered.1
        )))
    }
}

pub struct Client {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    version: u64,
    next_id: u64,
}

impl Client {
    pub fn connect(sock: &Path, token_file: &Path) -> Result<Client, StageError> {
        Self::connect_with(
            sock,
            token_file,
            (limits::PROTOCOL_MIN, limits::PROTOCOL_MAX),
        )
    }

    pub fn connect_with(
        sock: &Path,
        token_file: &Path,
        protocol: (u64, u64),
    ) -> Result<Client, StageError> {
        let euid = unix::current_uid()?;
        let credentials = read_credentials(sock, token_file, euid)?;
        let stream = UnixStream::connect(sock).map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
                not_up(format!("no driver agent is listening: {error}"))
            }
            _ => StageError::new(
                ErrorCode::HostIoError,
                Phase::Execute,
                format!("connect to driver socket: {error}"),
            ),
        })?;
        let io = |error: std::io::Error| {
            StageError::new(
                ErrorCode::HostIoError,
                Phase::Execute,
                format!("driver socket setup: {error}"),
            )
        };
        stream
            .set_read_timeout(Some(Duration::from_millis(limits::DEFAULT_OP_TIMEOUT_MS)))
            .map_err(io)?;
        stream
            .set_write_timeout(Some(Duration::from_millis(
                limits::DEFAULT_WRITE_TIMEOUT_MS,
            )))
            .map_err(io)?;
        // Verify the server before the token leaves this process (contract §2.3 step 4).
        let cred = unix::peer_cred(&stream)?;
        let actual = ProcessIdentity::of(credentials.pid);
        crate::peer::verify_server(
            &cred,
            euid,
            credentials.pid,
            &credentials.start_identity,
            actual.as_ref().map(ProcessIdentity::as_str),
        )
        .map_err(|reason| peer_denied(format!("the server was not verified: {reason}")))?;
        let mut client = Client {
            reader: BufReader::new(stream.try_clone().map_err(io)?),
            writer: stream,
            version: limits::PROTOCOL_MIN,
            next_id: 1,
        };
        let mut hello = json!({"protocol": {"min": protocol.0, "max": protocol.1},
            "run_id": credentials.run_id, "role": "client", "token": credentials.token.hex(),
            "client": {"name": "stage-driver", "version": env!("CARGO_PKG_VERSION")}});
        let result = client.exchange("hello", &mut hello);
        // The token string inside the hello value and the encoded frame are wiped after use;
        // copies inside serde_json, the kernel socket buffers and the agent are out of reach.
        wipe_hello(&mut hello);
        let result = result?;
        let negotiated = result
            .get("protocol")
            .and_then(Value::as_u64)
            .ok_or_else(|| peer_denied("hello result carries no protocol version"))?;
        client.version = accept_protocol(negotiated, protocol)?;
        Ok(client)
    }

    pub fn call(&mut self, op: &str, mut args: Value) -> Result<Value, StageError> {
        self.exchange(op, &mut args)
    }

    fn exchange(&mut self, op: &str, args: &mut Value) -> Result<Value, StageError> {
        let id = format!("c{}", self.next_id);
        self.next_id += 1;
        let mut frame =
            serde_json::to_vec(&json!({"v": self.version, "id": id, "op": op, "args": args}))
                .map_err(|error| frame_error(format!("encode request: {error}")))?;
        frame.push(b'\n');
        self.writer
            .write_all(&frame)
            .map_err(|error| frame_error(format!("write request: {error}")))?;
        let mut line = Vec::new();
        match read_capped_line(
            &mut self.reader,
            limits::MAX_RESPONSE_FRAME_BYTES,
            &mut line,
        )
        .map_err(|error| frame_error(format!("read response: {error}")))?
        {
            CappedLine::Line => {}
            _ => {
                return Err(frame_error(
                    "response frame is missing, partial or too large",
                ))
            }
        }
        let body = &line[..line.len() - 1];
        let mut reply = wire::parse_frame(body, limits::MAX_RESPONSE_PARSED_BYTES)
            .map_err(|fault| frame_error(format!("bad response frame: {}", fault.reason())))?;
        let ok = reply.get("ok").and_then(Value::as_bool);
        let reply_id = reply.get("id").cloned();
        match (ok, reply_id) {
            (Some(true), Some(Value::String(reply_id))) if reply_id == id => reply
                .get_mut("result")
                .map(Value::take)
                .ok_or_else(|| frame_error("success response has no result")),
            (Some(false), _) => {
                let error = reply
                    .get_mut("error")
                    .map(Value::take)
                    .ok_or_else(|| frame_error("failure response has no error"))?;
                Err(serde_json::from_value(error)
                    .map_err(|error| frame_error(format!("malformed error object: {error}")))?)
            }
            _ => Err(frame_error("response does not answer the request")),
        }
    }
}

fn frame_error(message: impl Into<String>) -> StageError {
    StageError::new(
        ErrorCode::HarnessInvariantViolation,
        Phase::Execute,
        message,
    )
}

fn wipe_hello(hello: &mut Value) {
    if let Some(Value::String(token)) = hello.get_mut("token") {
        crate::token::wipe_string(std::mem::take(token));
    }
}
