use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use stage_core::error::{ErrorCode, Phase, StageError};

use crate::protocol::ViewerStatus as Status;

/// Maximum accepted viewer control reply line. Capture replies carry PNG hex, so this is larger
/// than the 64 KiB request frame bound while still refusing unbounded lines.
pub const MAX_VIEWER_REPLY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerCapture {
    pub bytes: Vec<u8>,
    pub media_type: String,
    pub extension: String,
    pub nonblack_milli: u64,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerInputResult {
    pub events: u64,
    pub mechanism: String,
    pub observation_source: String,
}

fn response_error(value: &Value) -> StageError {
    let code = value
        .get("code")
        .and_then(Value::as_str)
        .and_then(ErrorCode::from_code)
        .unwrap_or(ErrorCode::HarnessInternalError);
    let message = value
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("viewer control request failed")
        .to_owned();
    let mut error = StageError::new(code, Phase::Viewer, message);
    if let Some(details) = value.get("details") {
        error.details = details.clone();
    }
    error
}

/// Thin client for a `stage-viewerd` control socket.
#[derive(Debug, Clone)]
pub struct ViewerClient {
    socket_path: PathBuf,
    timeout_ms: u64,
}

impl ViewerClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout_ms: 30_000,
        }
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms.max(1);
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn call(&self, request: &Value) -> Result<Value, StageError> {
        let metadata = std::fs::symlink_metadata(&self.socket_path).map_err(|error| {
            StageError::new(
                ErrorCode::ViewerDropped,
                Phase::Viewer,
                format!(
                    "viewer socket {} unavailable: {error}",
                    self.socket_path.display()
                ),
            )
        })?;
        if !metadata.file_type().is_socket() {
            return Err(StageError::new(
                ErrorCode::ViewerDropped,
                Phase::Viewer,
                format!(
                    "viewer endpoint {} is not a socket",
                    self.socket_path.display()
                ),
            ));
        }
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(StageError::new(
                ErrorCode::PolicyPeerDenied,
                Phase::Viewer,
                format!(
                    "viewer socket {} has mode {mode:o}, expected 600",
                    self.socket_path.display()
                ),
            ));
        }
        let owner_uid = stage_platform::unix::current_uid()?;
        let identity = stage_platform::unix::socket_identity(&self.socket_path)?;
        if identity.is_some_and(|identity| identity.uid != owner_uid) {
            return Err(StageError::new(
                ErrorCode::PolicyPeerDenied,
                Phase::Viewer,
                format!(
                    "viewer socket {} is not owned by uid {owner_uid}",
                    self.socket_path.display()
                ),
            ));
        }
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|error| {
            StageError::new(
                ErrorCode::ViewerDropped,
                Phase::Viewer,
                format!(
                    "connect viewer socket {}: {error}",
                    self.socket_path.display()
                ),
            )
        })?;
        let peer_uid = stage_platform::unix::peer_uid(&stream)?;
        if !stage_platform::unix::peer_allowed(peer_uid, owner_uid) {
            return Err(StageError::new(
                ErrorCode::PolicyPeerDenied,
                Phase::Viewer,
                format!("viewer control peer uid {peer_uid} does not match owner uid {owner_uid}"),
            ));
        }
        let timeout = Duration::from_millis(self.timeout_ms);
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|error| viewer_io_error("set viewer read timeout", error))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|error| viewer_io_error("set viewer write timeout", error))?;
        let read_stream = stream
            .try_clone()
            .map_err(|error| viewer_io_error("clone viewer socket", error))?;
        let mut reader = BufReader::new(read_stream);
        let text = serde_json::to_string(request).map_err(|error| {
            StageError::new(
                ErrorCode::HarnessInternalError,
                Phase::Viewer,
                format!("serialize viewer request: {error}"),
            )
        })?;
        stream
            .write_all(text.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
            .map_err(|error| viewer_io_error("write viewer request", error))?;
        let mut line = String::new();
        let read = (&mut reader)
            .take((MAX_VIEWER_REPLY_BYTES + 1) as u64)
            .read_line(&mut line)
            .map_err(|error| viewer_io_error("read viewer reply", error))?;
        if read == 0 {
            return Err(StageError::new(
                ErrorCode::ViewerDropped,
                Phase::Viewer,
                "viewer closed the control connection without a reply",
            ));
        }
        if line.len() > MAX_VIEWER_REPLY_BYTES || !line.ends_with('\n') {
            return Err(StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::Viewer,
                format!("viewer reply exceeds {MAX_VIEWER_REPLY_BYTES} bytes or is truncated"),
            ));
        }
        let response: Value = serde_json::from_str(line.trim()).map_err(|error| {
            StageError::new(
                ErrorCode::HarnessInternalError,
                Phase::Viewer,
                format!("viewer reply is not JSON: {error}"),
            )
        })?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(response_error(&response));
        }
        Ok(response)
    }

    pub fn status(&self) -> Result<Status, StageError> {
        let response = self.call(&json!({"op": "status"}))?;
        Status::from_json(&response).ok_or_else(|| {
            StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::Viewer,
                "viewer status response is missing required fields",
            )
        })
    }

    pub fn set_session(&self, login_epoch: u64) -> Result<(), StageError> {
        let response = self.call(&json!({"op": "set_session", "login_epoch": login_epoch}))?;
        if response.get("login_epoch").and_then(Value::as_u64) != Some(login_epoch) {
            return Err(StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::Viewer,
                "viewer did not accept the session login epoch",
            ));
        }
        Ok(())
    }

    pub fn capture(&self, selector: &str, scale: u32) -> Result<ViewerCapture, StageError> {
        let response = self.call(&json!({
            "op": "capture",
            "selector": selector,
            "scale": scale.max(1),
        }))?;
        let hex = response
            .get("png_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                StageError::new(
                    ErrorCode::HarnessInvariantViolation,
                    Phase::Viewer,
                    "viewer capture response is missing png_hex",
                )
            })?;
        let bytes = hex_decode(hex).map_err(|message| {
            StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::Viewer,
                format!("viewer capture payload is invalid: {message}"),
            )
        })?;
        if bytes.is_empty() {
            return Err(StageError::new(
                ErrorCode::ViewerCaptureBroken,
                Phase::Artifact,
                "viewer capture returned an empty frame",
            ));
        }
        Ok(ViewerCapture {
            bytes,
            media_type: response
                .get("media_type")
                .and_then(Value::as_str)
                .unwrap_or("image/png")
                .to_owned(),
            extension: response
                .get("extension")
                .and_then(Value::as_str)
                .unwrap_or("png")
                .to_owned(),
            nonblack_milli: response
                .get("nonblack")
                .and_then(Value::as_f64)
                .map_or(0, |value| (value.clamp(0.0, 1.0) * 1000.0).round() as u64),
            width: response
                .get("width")
                .and_then(Value::as_u64)
                .map_or(0, |value| value as u32),
            height: response
                .get("height")
                .and_then(Value::as_u64)
                .map_or(0, |value| value as u32),
        })
    }

    pub fn input(&self, operation: &str, action: &Value) -> Result<ViewerInputResult, StageError> {
        let response = self.call(&json!({
            "op": "input",
            "operation": operation,
            "action": action,
        }))?;
        let events = response
            .get("events")
            .and_then(Value::as_u64)
            .unwrap_or(u64::MIN);
        if events == 0 {
            return Err(StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::Execute,
                "viewer input response reported zero delivered events",
            ));
        }
        Ok(ViewerInputResult {
            events,
            mechanism: response
                .get("mechanism")
                .and_then(Value::as_str)
                .unwrap_or("viewer RFB HID")
                .to_owned(),
            observation_source: response
                .get("observation_source")
                .and_then(Value::as_str)
                .unwrap_or("host_probe")
                .to_owned(),
        })
    }

    pub fn shutdown(&self) -> Result<(), StageError> {
        let response = self.call(&json!({"op": "shutdown"}))?;
        if response.get("stopping").and_then(Value::as_bool) != Some(true) {
            return Err(StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::Viewer,
                "viewer did not acknowledge shutdown",
            ));
        }
        Ok(())
    }
}

fn viewer_io_error(context: &str, error: std::io::Error) -> StageError {
    let code = match error.kind() {
        std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::UnexpectedEof
        | std::io::ErrorKind::ConnectionRefused => ErrorCode::ViewerDropped,
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            ErrorCode::ViewerCaptureBroken
        }
        _ => ErrorCode::HostIoError,
    };
    StageError::new(code, Phase::Viewer, format!("{context}: {error}"))
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err(String::from("odd hex length"));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let high = hex_val(pair[0]).ok_or_else(|| String::from("invalid hex digit"))?;
        let low = hex_val(pair[1]).ok_or_else(|| String::from("invalid hex digit"))?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
