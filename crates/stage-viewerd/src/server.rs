use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::observe::ObservationSource;

use crate::protocol::{InputCommand, ViewerStatus};
use crate::transport::{ViewerTransport, ViewerTransportErrorKind};

const STATE_SCHEMA_VERSION: u32 = 1;
const MAX_VIEWER_CONNECTIONS: usize = 8;
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_VIEWER_FRAME_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerStateFile {
    pub schema_version: u32,
    #[serde(flatten)]
    pub status: ViewerStatus,
}

impl ViewerStateFile {
    pub fn new(status: ViewerStatus) -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            status,
        }
    }

    pub fn load(path: &Path) -> Result<Self, StageError> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            StageError::new(
                ErrorCode::HostIoError,
                Phase::Viewer,
                format!("read viewer state {}: {error}", path.display()),
            )
        })?;
        serde_json::from_str(&text).map_err(|error| {
            StageError::new(
                ErrorCode::DaemonStateStale,
                Phase::Viewer,
                format!("viewer state {} is invalid: {error}", path.display()),
            )
        })
    }
}

#[derive(Debug, Clone)]
pub struct ViewerConfig {
    pub socket_path: PathBuf,
    pub metadata_path: PathBuf,
    pub generation: u64,
    pub stage: String,
    pub login_epoch: Option<u64>,
    pub capture_timeout_ms: u64,
    pub black_fraction_threshold: f64,
    pub connected_since: u64,
}

struct ViewerInner {
    status: ViewerStatus,
    config: ViewerConfig,
    transport: Box<dyn ViewerTransport>,
    stopping: bool,
}

impl ViewerInner {
    fn persist(&self) -> Result<(), StageError> {
        let file = ViewerStateFile::new(self.status.clone());
        let mut text = serde_json::to_string_pretty(&file).map_err(|error| {
            StageError::new(
                ErrorCode::HarnessInternalError,
                Phase::Viewer,
                format!("serialize viewer state: {error}"),
            )
        })?;
        text.push('\n');
        stage_platform::store::write_atomic_private(
            &self.config.metadata_path,
            text.as_bytes(),
            0o600,
        )
    }

    fn error(code: ErrorCode, phase: Phase, message: impl Into<String>) -> StageError {
        StageError::new(code, phase, message)
    }

    fn mark_taint(&mut self, code: ErrorCode, message: &str) -> StageError {
        let reason = code.as_str().to_owned();
        if self.status.tainted.is_none() {
            self.status.tainted = Some(reason.clone());
        }
        self.status.capture_ok = false;
        if code == ErrorCode::ViewerDropped {
            self.status.connected = false;
        }
        if let Err(error) = self.persist() {
            let mut combined = Self::error(code, Phase::Viewer, message.to_owned());
            combined.details = json!({
                "taint": reason,
                "viewer_state_write_error": error.code.as_str(),
                "viewer_state_write_message": error.message,
                "requires_reset": true,
            });
            return combined;
        }
        let mut error = Self::error(code, Phase::Viewer, message.to_owned());
        error.details =
            json!({"taint": reason, "generation": self.status.generation, "requires_reset": true});
        error
    }

    fn taint_code(&self) -> Option<ErrorCode> {
        self.status.tainted.as_deref().and_then(|reason| {
            if reason == ErrorCode::ViewerDropped.as_str() {
                Some(ErrorCode::ViewerDropped)
            } else if reason == ErrorCode::ViewerCaptureBroken.as_str() {
                Some(ErrorCode::ViewerCaptureBroken)
            } else {
                ErrorCode::from_code(reason)
            }
        })
    }

    fn tainted_error(&self) -> StageError {
        let code = self.taint_code().unwrap_or(ErrorCode::ViewerCaptureBroken);
        let mut error = Self::error(
            code,
            Phase::Viewer,
            format!(
                "viewer generation {} is tainted ({}); reset the stage session",
                self.status.generation,
                self.status.tainted.as_deref().unwrap_or("tainted")
            ),
        );
        error.details = json!({
            "generation": self.status.generation,
            "tainted": self.status.tainted,
            "requires_reset": true,
        });
        error
    }

    fn handle(&mut self, request: &Value) -> Value {
        let op = request.get("op").and_then(Value::as_str).unwrap_or("");
        match op {
            "status" | "ping" => self.status.to_json(),
            "set_session" => {
                let Some(login_epoch) = request.get("login_epoch").and_then(Value::as_u64) else {
                    return error_json(&Self::error(
                        ErrorCode::RequestInvalid,
                        Phase::Viewer,
                        "set_session requires integer login_epoch",
                    ));
                };
                self.status.login_epoch = Some(login_epoch);
                match self.persist() {
                    Ok(()) => json!({"ok": true, "login_epoch": login_epoch}),
                    Err(error) => error_json(&error),
                }
            }
            "capture" | "shot" => {
                if let Some(code) = self.taint_code() {
                    return error_json(&self.tainted_error_with(code));
                }
                if !self.status.connected || !self.transport.is_alive() {
                    let error = self.mark_taint(
                        ErrorCode::ViewerDropped,
                        "viewer connection dropped before capture",
                    );
                    return error_json(&error);
                }
                let timeout_ms = request
                    .get("timeout_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(self.config.capture_timeout_ms);
                let scale = request.get("scale").and_then(Value::as_u64).unwrap_or(1) as u32;
                match self.transport.capture(timeout_ms.max(1)) {
                    Ok(frame) => {
                        let nonblack = frame.nonblack_fraction();
                        if nonblack <= self.config.black_fraction_threshold {
                            let error = self.mark_taint(
                                ErrorCode::ViewerCaptureBroken,
                                &format!("capture returned a black frame (nonblack={nonblack:.4})"),
                            );
                            return error_json(&error);
                        }
                        let png = frame.to_png(scale);
                        if png.is_empty() {
                            let error = self.mark_taint(
                                ErrorCode::ViewerCaptureBroken,
                                "capture frame could not be encoded",
                            );
                            return error_json(&error);
                        }
                        self.status.captures = self.status.captures.saturating_add(1);
                        self.status.capture_ok = true;
                        json!({
                            "ok": true,
                            "media_type": "image/png",
                            "extension": "png",
                            "png_hex": hex_encode(&png),
                            "width": frame.width,
                            "height": frame.height,
                            "nonblack": nonblack,
                            "observation_source": ObservationSource::HostProbe.as_str(),
                            "generation": self.status.generation,
                        })
                    }
                    Err(error) => {
                        let (code, taints) = match error.kind {
                            ViewerTransportErrorKind::Closed => (ErrorCode::ViewerDropped, true),
                            ViewerTransportErrorKind::Timeout
                            | ViewerTransportErrorKind::Protocol => {
                                (ErrorCode::ViewerCaptureBroken, true)
                            }
                            ViewerTransportErrorKind::Input => {
                                (ErrorCode::ViewerInputNotLive, false)
                            }
                        };
                        if taints {
                            error_json(&self.mark_taint(code, &error.message))
                        } else {
                            error_json(&Self::error(code, Phase::Artifact, error.message))
                        }
                    }
                }
            }
            "input" => {
                if let Some(code) = self.taint_code() {
                    return error_json(&self.tainted_error_with(code));
                }
                if !self.status.connected || !self.transport.is_alive() {
                    let error = self.mark_taint(
                        ErrorCode::ViewerDropped,
                        "viewer connection dropped before input",
                    );
                    return error_json(&error);
                }
                let operation = request
                    .get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let Some(action) = request.get("action").cloned() else {
                    return error_json(&Self::error(
                        ErrorCode::DriverInvalidArgument,
                        Phase::Execute,
                        "input requires operation and object action",
                    ));
                };
                if operation.is_empty() || !action.is_object() {
                    return error_json(&Self::error(
                        ErrorCode::DriverInvalidArgument,
                        Phase::Execute,
                        "input requires operation and object action",
                    ));
                }
                let command = InputCommand { operation, action };
                match self.transport.input(&command) {
                    Ok(events) => {
                        self.status.inputs = self.status.inputs.saturating_add(events);
                        json!({
                            "ok": true,
                            "events": events,
                            "operation": command.operation,
                            "action": command.action,
                            "mechanism": "viewer RFB HID",
                            "observation_source": ObservationSource::HostProbe.as_str(),
                            "generation": self.status.generation,
                        })
                    }
                    Err(error) => match error.kind {
                        ViewerTransportErrorKind::Closed => {
                            error_json(&self.mark_taint(ErrorCode::ViewerDropped, &error.message))
                        }
                        _ => error_json(&Self::error(
                            ErrorCode::ViewerInputNotLive,
                            Phase::Execute,
                            error.message,
                        )),
                    },
                }
            }
            "shutdown" | "stop" => {
                self.status.connected = false;
                self.status.capture_ok = false;
                self.stopping = true;
                let persist = self.persist();
                if let Err(error) = persist {
                    return error_json(&error);
                }
                json!({"ok": true, "stopping": true, "generation": self.status.generation})
            }
            other => error_json(
                &Self::error(
                    ErrorCode::RequestUnknownOp,
                    Phase::Viewer,
                    format!("unknown viewer op '{other}'"),
                )
                .with_details(json!({"op": other})),
            ),
        }
    }

    fn tainted_error_with(&self, code: ErrorCode) -> StageError {
        let mut error = self.tainted_error();
        error.code = code;
        error
    }
}

fn error_json(error: &StageError) -> Value {
    json!({
        "ok": false,
        "code": error.code.as_str(),
        "message": error.message,
        "details": error.details,
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Owns a bound viewer control socket and the serving thread.
pub struct ViewerServer {
    config: ViewerConfig,
    transport: Box<dyn ViewerTransport>,
}

impl ViewerServer {
    pub fn new(config: ViewerConfig, transport: Box<dyn ViewerTransport>) -> Self {
        Self { config, transport }
    }

    /// Bind the control socket, publish state metadata and start serving.
    pub fn start(self) -> Result<RunningViewer, StageError> {
        let socket_path = self.config.socket_path.clone();
        let parent = socket_path
            .parent()
            .ok_or_else(|| {
                StageError::new(
                    ErrorCode::ConfigUsageInvalid,
                    Phase::Viewer,
                    "viewer socket path has no parent directory",
                )
            })?
            .to_path_buf();
        stage_platform::store::ensure_private_dir(&parent)?;
        let owner_uid = stage_platform::unix::current_uid()?;
        if let Some(existing) = stage_platform::unix::socket_identity(&socket_path)? {
            if existing.uid != owner_uid {
                return Err(StageError::new(
                    ErrorCode::PolicyPeerDenied,
                    Phase::Viewer,
                    format!(
                        "refusing to replace viewer socket {} owned by uid {} (current uid {owner_uid})",
                        socket_path.display(),
                        existing.uid
                    ),
                ));
            }
            match UnixStream::connect(&socket_path) {
                Ok(_) => {
                    return Err(StageError::new(
                        ErrorCode::DaemonBusy,
                        Phase::Viewer,
                        format!(
                            "another viewer already listens on {}",
                            socket_path.display()
                        ),
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                    stage_platform::store::remove_file_if_exists(&socket_path)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(StageError::new(
                        ErrorCode::HostIoError,
                        Phase::Viewer,
                        format!(
                            "cannot verify existing viewer socket {}: {error}",
                            socket_path.display()
                        ),
                    ));
                }
            }
        }
        let listener = UnixListener::bind(&socket_path).map_err(|error| {
            StageError::new(
                ErrorCode::HostIoError,
                Phase::Viewer,
                format!("bind viewer socket {}: {error}", socket_path.display()),
            )
        })?;
        stage_platform::unix::set_file_permissions(&socket_path, 0o600)?;
        let status = ViewerStatus {
            generation: self.config.generation,
            stage: self.config.stage.clone(),
            login_epoch: self.config.login_epoch,
            owner_pid: std::process::id(),
            connected: self.transport.is_alive(),
            capture_ok: false,
            connected_since: self.config.connected_since,
            tainted: None,
            captures: 0,
            inputs: 0,
        };
        let metadata_path = self.config.metadata_path.clone();
        let inner = ViewerInner {
            status,
            config: self.config,
            transport: self.transport,
            stopping: false,
        };
        if let Err(error) = inner.persist() {
            if let Err(cleanup_error) = stage_platform::store::remove_file_if_exists(&socket_path) {
                eprintln!(
                    "stage-viewerd: cleanup start socket {} failed: {}",
                    socket_path.display(),
                    cleanup_error.message
                );
            }
            return Err(error);
        }
        let shared = Arc::new(Mutex::new(inner));
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_flag = shutdown.clone();
        let thread_socket = socket_path.clone();
        let thread_metadata = shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .config
            .metadata_path
            .clone();
        let worker = shared.clone();
        let join = std::thread::Builder::new()
            .name(String::from("stage-viewerd"))
            .spawn(move || {
                accept_loop(listener, worker, shutdown_flag, owner_uid);
                cleanup_artifacts(&thread_socket, &thread_metadata);
            })
            .map_err(|error| {
                cleanup_artifacts(&socket_path, &metadata_path);
                StageError::new(
                    ErrorCode::HostIoError,
                    Phase::Viewer,
                    format!("spawn viewer control thread: {error}"),
                )
            })?;
        Ok(RunningViewer {
            socket_path,
            join: Some(join),
            shared,
            shutdown,
        })
    }
}

fn cleanup_file(path: &Path, what: &str) {
    if let Err(error) = stage_platform::store::remove_file_if_exists(path) {
        eprintln!(
            "stage-viewerd: cleanup {what} {} failed: {}",
            path.display(),
            error.message
        );
    }
}

fn cleanup_artifacts(socket_path: &Path, metadata_path: &Path) {
    cleanup_file(socket_path, "socket");
    cleanup_file(metadata_path, "metadata");
}

fn reject_connection(mut stream: UnixStream, error: StageError) {
    let Ok(text) = serde_json::to_string(&error_json(&error)) else {
        return;
    };
    let write = stream
        .write_all(text.as_bytes())
        .and_then(|()| stream.write_all(b"\n"))
        .and_then(|()| stream.flush());
    if let Err(write_error) = write {
        eprintln!("stage-viewerd: write rejection failed: {write_error}");
    }
}

fn accept_loop(
    listener: UnixListener,
    state: Arc<Mutex<ViewerInner>>,
    shutdown: Arc<AtomicBool>,
    owner_uid: u32,
) {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let (stream, _) = match listener.accept() {
            Ok(accepted) => accepted,
            Err(_error) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let mut guard = state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.status.capture_ok = false;
                guard.status.connected = false;
                guard.status.tainted = Some(ErrorCode::ViewerDropped.as_str().to_owned());
                let persist = guard.persist();
                if let Err(error) = persist {
                    eprintln!("stage-viewerd: accept loop failed: {}", error.message);
                }
                break;
            }
        };
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let peer_uid = match stage_platform::unix::peer_uid(&stream) {
            Ok(uid) => uid,
            Err(error) => {
                reject_connection(stream, error);
                continue;
            }
        };
        if !stage_platform::unix::peer_allowed(peer_uid, owner_uid) {
            let error = StageError::new(
                ErrorCode::PolicyPeerDenied,
                Phase::Viewer,
                format!("viewer control peer uid {peer_uid} does not match owner uid {owner_uid}"),
            );
            reject_connection(stream, error);
            continue;
        }
        if active.load(Ordering::SeqCst) >= MAX_VIEWER_CONNECTIONS {
            let error = StageError::new(
                ErrorCode::DaemonBusy,
                Phase::Viewer,
                format!("viewer control connection limit ({MAX_VIEWER_CONNECTIONS}) reached"),
            );
            reject_connection(stream, error);
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let worker_state = state.clone();
        let worker_shutdown = shutdown.clone();
        let worker_active = active.clone();
        let spawned = std::thread::Builder::new()
            .name(String::from("stage-viewerd-conn"))
            .spawn(move || {
                serve_connection(stream, &worker_state, &worker_shutdown);
                worker_active.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn serve_connection(
    stream: UnixStream,
    state: &Arc<Mutex<ViewerInner>>,
    shutdown: &Arc<AtomicBool>,
) {
    let socket_path = {
        let guard = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.config.socket_path.clone()
    };
    if let Err(error) = stream.set_read_timeout(Some(CONNECTION_IO_TIMEOUT)) {
        eprintln!("stage-viewerd: set connection read timeout failed: {error}");
        return;
    }
    if let Err(error) = stream.set_write_timeout(Some(CONNECTION_IO_TIMEOUT)) {
        eprintln!("stage-viewerd: set connection write timeout failed: {error}");
        return;
    }
    let Ok(read_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_stream);
    let mut writer = stream;
    loop {
        let mut line = Vec::new();
        let read = match (&mut reader)
            .take((MAX_VIEWER_FRAME_BYTES + 1) as u64)
            .read_until(b'\n', &mut line)
        {
            Ok(read) => read,
            Err(_) => break,
        };
        if read == 0 {
            break;
        }
        if line.len() > MAX_VIEWER_FRAME_BYTES || !line.ends_with(b"\n") {
            let response = error_json(&StageError::new(
                ErrorCode::RequestInvalid,
                Phase::Viewer,
                format!(
                    "viewer control frame exceeds {MAX_VIEWER_FRAME_BYTES} bytes or lacks newline"
                ),
            ));
            let Ok(text) = serde_json::to_string(&response) else {
                break;
            };
            if writer.write_all(text.as_bytes()).is_err()
                || writer.write_all(b"\n").is_err()
                || writer.flush().is_err()
            {
                break;
            }
            break;
        }
        let Ok(line_text) = std::str::from_utf8(&line) else {
            break;
        };
        let trimmed = line_text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(request) => {
                let mut guard = state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let response = guard.handle(&request);
                let stopping = guard.stopping;
                drop(guard);
                if stopping {
                    shutdown.store(true, Ordering::SeqCst);
                    if let Err(error) = UnixStream::connect(&socket_path) {
                        eprintln!("stage-viewerd: shutdown wake connect failed: {error}");
                    }
                    // Unlink before acknowledging: the ack is the completion signal clients
                    // wait on, so the socket must already be gone when they see it.
                    cleanup_file(&socket_path, "socket");
                }
                response
            }
            Err(error) => error_json(&StageError::new(
                ErrorCode::RequestInvalid,
                Phase::Viewer,
                format!("invalid viewer request JSON: {error}"),
            )),
        };
        if let Ok(text) = serde_json::to_string(&response) {
            if writer.write_all(text.as_bytes()).is_err() {
                break;
            }
            if writer.write_all(b"\n").is_err() || writer.flush().is_err() {
                break;
            }
        } else {
            eprintln!("stage-viewerd: serialize response failed");
        }
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
    }
}

/// Running viewer server handle; keeps socket/metadata available until shut down.
pub struct RunningViewer {
    socket_path: PathBuf,
    join: Option<JoinHandle<()>>,
    shared: Arc<Mutex<ViewerInner>>,
    shutdown: Arc<AtomicBool>,
}

impl RunningViewer {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn metadata_path(&self) -> PathBuf {
        self.shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .config
            .metadata_path
            .clone()
    }

    pub fn status(&self) -> ViewerStatus {
        self.shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .status
            .clone()
    }

    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        stage_core::error::best_effort(
            UnixStream::connect(&self.socket_path),
            "viewerd.shutdown_wake",
        );
        self.join_thread();
    }

    /// Wait until the viewer stops (for example after a `shutdown` control request).
    pub fn wait(mut self) {
        self.join_thread();
    }

    fn join_thread(&mut self) {
        if let Some(join) = self.join.take() {
            stage_core::error::best_effort(join.join().map_err(|_| ()), "viewerd.join");
        }
        let metadata = self.metadata_path();
        cleanup_artifacts(&self.socket_path, &metadata);
    }
}
