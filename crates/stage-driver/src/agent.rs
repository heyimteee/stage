//! Server core: bring-up (contract §2.2), per-connection auth and dispatch (§2.4).

use std::collections::BTreeMap;
use std::io::{BufReader, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;

use nix::errno::Errno;
use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::redact::{redact_envelope_value, Redactor};
use stage_platform::line_reader::{read_capped_line, CappedLine};
use stage_platform::process::ProcessIdentity;
use stage_platform::{paths, secure_fs, store, unix};

use crate::backend::DriverBackend;
use crate::journal::Journal;
use crate::limits::{self, Timeouts};
use crate::op::OpCtx;
use crate::peer;
use crate::token::{DriverToken, Entropy};
use crate::wire::{self, EnvelopeError, FrameFault, Request};

pub const READY_SCHEMA_VERSION: u32 = 1;
const READY_FILE: &str = "ready.json";
const TOKEN_FILE: &str = "token";
const SOCKET_FILE: &str = "driver.sock";
const DRIVER_DIR_MODE: u32 = 0o700;
const PRIVATE_FILE_MODE: u32 = 0o600;
const DENIED_MESSAGE: &str = "driver connection denied";

pub struct AgentConfig {
    pub run_id: String,
    pub session_id: String,
    pub driver_dir: PathBuf,
    pub journal_path: PathBuf,
    pub euid: u32,
    pub redactor: Redactor,
    pub timeouts: Timeouts,
}

struct Shared {
    run_id: String,
    session_id: String,
    euid: u32,
    token: DriverToken,
    backend: Arc<dyn DriverBackend>,
    journal: Journal,
    redactor: Redactor,
    timeouts: Timeouts,
    shutdown: AtomicBool,
    accept_failed: AtomicBool,
    next_conn: AtomicU64,
    streams: Mutex<BTreeMap<u64, UnixStream>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

pub struct Agent {
    shared: Arc<Shared>,
    driver_dir: PathBuf,
    accept: Option<JoinHandle<()>>,
}

fn invariant(message: impl Into<String>) -> StageError {
    StageError::new(
        ErrorCode::HarnessInvariantViolation,
        Phase::Execute,
        message,
    )
}

fn io_failure(context: &str, error: impl std::fmt::Display) -> StageError {
    StageError::new(
        ErrorCode::HostIoError,
        Phase::Execute,
        format!("{context}: {error}"),
    )
}

impl Agent {
    /// Bring up the agent in the exact order of contract §2.2. Anything it created is removed
    /// again if a later step fails; an existing `driver/` is a conflict and is never touched.
    pub fn start(
        config: AgentConfig,
        backend: Arc<dyn DriverBackend>,
        entropy: &dyn Entropy,
    ) -> Result<Agent, StageError> {
        let driver_dir = config.driver_dir.clone();
        match std::fs::symlink_metadata(&driver_dir) {
            Ok(_) => {
                return Err(StageError::new(
                    ErrorCode::DriverConflict,
                    Phase::SessionStart,
                    format!("driver directory {} already exists", driver_dir.display()),
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_failure("stat driver directory", error)),
        }
        secure_fs::create_fresh_private_dir(&driver_dir, config.euid)?;
        match Self::bring_up(config, backend, entropy) {
            Ok(agent) => Ok(agent),
            Err(error) => {
                secure_fs::remove_tree_no_follow(&driver_dir)?;
                Err(error)
            }
        }
    }

    fn bring_up(
        config: AgentConfig,
        backend: Arc<dyn DriverBackend>,
        entropy: &dyn Entropy,
    ) -> Result<Agent, StageError> {
        let dir_fd = secure_fs::open_dir_path_nofollow(&config.driver_dir)?;
        let metadata =
            std::fs::File::from(dir_fd.try_clone().map_err(|e| io_failure("dup dir", e))?)
                .metadata()
                .map_err(|error| io_failure("stat driver directory", error))?;
        if metadata.uid() != config.euid || metadata.mode() & 0o7777 != DRIVER_DIR_MODE {
            return Err(StageError::new(
                ErrorCode::PolicyGuardRefused,
                Phase::SessionStart,
                "driver directory is not a private directory owned by the agent",
            ));
        }
        let token = DriverToken::mint(entropy)?;
        let file_text = token.file_text();
        let written =
            store::create_exclusive_private_file_at(&dir_fd, TOKEN_FILE, file_text.as_bytes());
        crate::token::wipe_string(file_text);
        written?;
        let socket = config.driver_dir.join(SOCKET_FILE);
        if socket.as_os_str().len() > paths::MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::SessionStart,
                format!(
                    "driver socket path {} exceeds the {} byte limit",
                    socket.display(),
                    paths::MAX_UNIX_SOCKET_PATH_BYTES
                ),
            ));
        }
        let listener =
            UnixListener::bind(&socket).map_err(|error| io_failure("bind driver socket", error))?;
        unix::set_file_permissions(&socket, PRIVATE_FILE_MODE)?;
        let identity = unix::socket_identity(&socket)?
            .ok_or_else(|| invariant("driver socket vanished after bind"))?;
        let start_identity = ProcessIdentity::of(std::process::id())
            .ok_or_else(|| invariant("cannot read the agent's own process identity"))?;
        let ready = json!({
            "schema_version": READY_SCHEMA_VERSION,
            "run_id": config.run_id,
            "protocol": {"min": limits::PROTOCOL_MIN, "max": limits::PROTOCOL_MAX},
            "pid": std::process::id(),
            "start_identity": start_identity.as_str(),
            "euid": config.euid,
            "socket": {"dev": identity.dev, "ino": identity.ino},
        });
        let ready_bytes = serde_json::to_vec(&ready)
            .map_err(|error| invariant(format!("encode ready file: {error}")))?;
        store::write_atomic_private(
            &config.driver_dir.join(READY_FILE),
            &ready_bytes,
            PRIVATE_FILE_MODE,
        )?;
        let secrets = [token.hex()];
        // The redactor keeps its own copy of the secret for the agent's life (not wipeable here).
        let redactor = config.redactor.with_known_secrets(&secrets);
        for secret in secrets {
            crate::token::wipe_string(secret);
        }
        let shared = Arc::new(Shared {
            redactor,
            timeouts: config.timeouts.validate()?,
            run_id: config.run_id,
            session_id: config.session_id,
            euid: config.euid,
            token,
            backend,
            journal: Journal::new(config.journal_path),
            shutdown: AtomicBool::new(false),
            accept_failed: AtomicBool::new(false),
            next_conn: AtomicU64::new(1),
            streams: Mutex::new(BTreeMap::new()),
            workers: Mutex::new(Vec::new()),
        });
        let accept_shared = Arc::clone(&shared);
        let accept = std::thread::spawn(move || accept_loop(&accept_shared, &listener));
        Ok(Agent {
            shared,
            driver_dir: config.driver_dir,
            accept: Some(accept),
        })
    }

    /// Stop serving, drop every connection and remove `driver/` (the agent created all of it).
    pub fn close(mut self) -> Result<(), StageError> {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            accept
                .join()
                .map_err(|_| invariant("driver accept thread panicked"))?;
        }
        for stream in lock(&self.shared.streams)?.values() {
            drop(stream.shutdown(std::net::Shutdown::Both));
        }
        let workers = std::mem::take(&mut *lock(&self.shared.workers)?);
        for worker in workers {
            worker
                .join()
                .map_err(|_| invariant("driver connection thread panicked"))?;
        }
        secure_fs::remove_tree_no_follow(&self.driver_dir)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, StageError> {
    mutex
        .lock()
        .map_err(|_| invariant("driver state lock poisoned"))
}

fn accept_loop(shared: &Arc<Shared>, listener: &UnixListener) {
    if listener.set_nonblocking(true).is_err() {
        shared.accept_failed.store(true, Ordering::SeqCst);
        drop(shared.journal.record("accept.failed", json!({})));
        return;
    }
    while !shared.shutdown.load(Ordering::SeqCst) {
        let mut fds = [PollFd::new(listener.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::from(limits::ACCEPT_POLL_MS)) {
            Ok(0) | Err(Errno::EINTR) => continue,
            Ok(_) => {}
            Err(_) => {
                shared.accept_failed.store(true, Ordering::SeqCst);
                drop(shared.journal.record("accept.failed", json!({})));
                return;
            }
        }
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => {
                // Fail closed and visibly: the session is tainted and the journal says why.
                shared.accept_failed.store(true, Ordering::SeqCst);
                drop(shared.journal.record("accept.failed", json!({})));
                return;
            }
        };
        if stream.set_nonblocking(false).is_err() {
            continue;
        }
        let conn_id = shared.next_conn.fetch_add(1, Ordering::SeqCst);
        let worker_shared = Arc::clone(shared);
        let worker = std::thread::spawn(move || serve(&worker_shared, stream, conn_id));
        match shared.workers.lock() {
            Ok(mut workers) => workers.push(worker),
            Err(_) => return,
        }
    }
}

impl Shared {
    fn tainted(&self) -> bool {
        self.accept_failed.load(Ordering::SeqCst) || self.journal.failed()
    }
}

fn tainted_error() -> StageError {
    StageError::new(
        ErrorCode::SessionTainted,
        Phase::Execute,
        "the driver session is tainted (journal or listener failure)",
    )
}

enum Session {
    AwaitHello,
    Ready { version: u64 },
}

fn serve(shared: &Shared, stream: UnixStream, conn_id: u64) {
    let outcome = serve_connection(shared, &stream, conn_id);
    let released = lock(&shared.streams).map(|mut streams| streams.remove(&conn_id));
    drop(stream.shutdown(std::net::Shutdown::Both));
    let failure = outcome.err().or_else(|| released.err());
    if let Some(error) = failure {
        // If this write fails the journal's failed flag taints the session, so it is not silent.
        drop(shared.journal.record(
            "conn.error",
            json!({"conn_id": conn_id, "code": error.code.as_str()}),
        ));
    }
}

fn serve_connection(shared: &Shared, stream: &UnixStream, conn_id: u64) -> Result<(), StageError> {
    stream
        .set_write_timeout(Some(Duration::from_millis(
            limits::DEFAULT_WRITE_TIMEOUT_MS,
        )))
        .map_err(|error| io_failure("set write timeout", error))?;
    lock(&shared.streams)?.insert(
        conn_id,
        stream
            .try_clone()
            .map_err(|error| io_failure("clone connection", error))?,
    );
    let mut writer = stream
        .try_clone()
        .map_err(|error| io_failure("clone connection", error))?;
    let authorized = unix::peer_cred(stream)
        .map_err(|_| "peer credentials are unreadable")
        .and_then(|cred| peer::authorize_client(&cred, shared.euid));
    let peer_pid = match authorized {
        Ok(pid) => pid,
        Err(check) => {
            shared.journal.record(
                "auth.denied",
                json!({"conn_id": conn_id, "check": "peer", "reason": check}),
            )?;
            return send_error(shared, &mut writer, None, 1, &denied());
        }
    };
    // A failed journal write has set the failed flag, so the session is tainted: say so.
    drop(shared.journal.record(
        "conn.open",
        json!({"conn_id": conn_id, "peer_pid": peer_pid}),
    ));
    if shared.tainted() {
        return send_error(shared, &mut writer, None, 1, &tainted_error());
    }
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    let mut session = Session::AwaitHello;
    loop {
        match read_capped_line(&mut reader, limits::MAX_REQUEST_FRAME_BYTES, &mut line)
            .map_err(|error| io_failure("read request frame", error))?
        {
            CappedLine::Eof => return Ok(()),
            CappedLine::Partial => {
                return shared.journal.record(
                    "frame.partial",
                    json!({"conn_id": conn_id, "bytes": line.len()}),
                )
            }
            CappedLine::TooLong => {
                let error = wire::frame_too_large_error(limits::MAX_REQUEST_FRAME_BYTES);
                return send_error(shared, &mut writer, None, 1, &error);
            }
            CappedLine::Line => {}
        }
        let body = &line[..line.len() - 1];
        let value = match wire::parse_frame(body) {
            Ok(value) => value,
            Err(fault) => return reject_frame(shared, &mut writer, fault),
        };
        let request = match Request::from_value(value) {
            Ok(request) => request,
            Err(EnvelopeError { id, error }) => {
                send_error(shared, &mut writer, id.as_deref(), 1, &error)?;
                // Deviation from §1.2 (recorded in §12): before `hello` an envelope fault closes
                // the connection instead of keeping it; an unauthenticated peer gets no retries.
                if matches!(session, Session::AwaitHello) {
                    return Ok(());
                }
                continue;
            }
        };
        match session {
            Session::AwaitHello => {
                if request.op != "hello" {
                    return deny(shared, &mut writer, &request, conn_id, "hello_required");
                }
                match hello(shared, &request, conn_id) {
                    Ok(HelloOutcome::Accepted { version, result }) => {
                        let frame = wire::ok_frame(&request.id, version, result, 0);
                        send(shared, &mut writer, frame)?;
                        session = Session::Ready { version };
                    }
                    Ok(HelloOutcome::Denied(check)) => {
                        return deny(shared, &mut writer, &request, conn_id, check)
                    }
                    Err(error) => {
                        return send_error(shared, &mut writer, Some(&request.id), 1, &error)
                    }
                }
            }
            Session::Ready { version } => {
                if request.v != version {
                    let error = wire::bad_version_error(version);
                    send_error(shared, &mut writer, Some(&request.id), version, &error)?;
                    continue;
                }
                if request.op == "hello" {
                    return deny(shared, &mut writer, &request, conn_id, "second_hello");
                }
                dispatch(shared, &mut writer, &request, conn_id)?;
            }
        }
    }
}

fn denied() -> StageError {
    StageError::new(
        ErrorCode::PolicyPeerDenied,
        Phase::Preflight,
        DENIED_MESSAGE,
    )
}

fn deny(
    shared: &Shared,
    writer: &mut UnixStream,
    request: &Request,
    conn_id: u64,
    check: &str,
) -> Result<(), StageError> {
    shared
        .journal
        .record("auth.denied", json!({"conn_id": conn_id, "check": check}))?;
    send_error(shared, writer, Some(&request.id), 1, &denied())
}

fn reject_frame(
    shared: &Shared,
    writer: &mut UnixStream,
    fault: FrameFault,
) -> Result<(), StageError> {
    send_error(shared, writer, None, 1, &wire::frame_fault_error(fault))
}

fn send_error(
    shared: &Shared,
    writer: &mut UnixStream,
    id: Option<&str>,
    version: u64,
    error: &StageError,
) -> Result<(), StageError> {
    let error = error
        .clone()
        .with_context("run_id", json!(shared.run_id))
        .with_context("operation", json!("driver"));
    send(shared, writer, wire::error_frame(id, version, &error)?)
}

fn send(shared: &Shared, writer: &mut UnixStream, frame: Value) -> Result<(), StageError> {
    let frame = redact_envelope_value(&shared.redactor, frame);
    let mut bytes = serde_json::to_vec(&frame)
        .map_err(|error| invariant(format!("encode response frame: {error}")))?;
    bytes.push(b'\n');
    if bytes.len() > limits::MAX_RESPONSE_FRAME_BYTES {
        return Err(invariant("response frame exceeds the size limit"));
    }
    writer
        .write_all(&bytes)
        .map_err(|error| io_failure("write response frame", error))
}

enum HelloOutcome {
    Accepted { version: u64, result: Value },
    Denied(&'static str),
}

fn string_arg<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, StageError> {
    args.get(key).and_then(Value::as_str).ok_or_else(|| {
        wire::invalid_argument(
            &format!("/args/{key}"),
            &format!("`{key}` must be a string"),
        )
    })
}

fn range_arg(args: &Map<String, Value>) -> Result<(u64, u64), StageError> {
    let bad = || wire::invalid_argument("/args/protocol", "`protocol` must be {min,max}");
    let Some(Value::Object(range)) = args.get("protocol") else {
        return Err(bad());
    };
    wire::check_keys(range, &["min", "max"]).map_err(|_| bad())?;
    let min = range.get("min").and_then(Value::as_u64).ok_or_else(bad)?;
    let max = range.get("max").and_then(Value::as_u64).ok_or_else(bad)?;
    if min == 0 || min > max {
        return Err(bad());
    }
    Ok((min, max))
}

fn hello(shared: &Shared, request: &Request, conn_id: u64) -> Result<HelloOutcome, StageError> {
    wire::check_keys(
        &request.args,
        &["protocol", "run_id", "role", "token", "client"],
    )?;
    let client = range_arg(&request.args)?;
    let run_id = string_arg(&request.args, "run_id")?;
    let role = string_arg(&request.args, "role")?;
    let token = string_arg(&request.args, "token")?;
    if role != "client" {
        return Ok(HelloOutcome::Denied("role"));
    }
    if run_id != shared.run_id {
        return Ok(HelloOutcome::Denied("run_id"));
    }
    let Some(presented) = DriverToken::parse_hex(token) else {
        return Ok(HelloOutcome::Denied("token_format"));
    };
    if !shared.token.matches(&presented) {
        return Ok(HelloOutcome::Denied("token_value"));
    }
    let low = client.0.max(limits::PROTOCOL_MIN);
    let high = client.1.min(limits::PROTOCOL_MAX);
    if low > high {
        return Err(wire::protocol_unsupported(
            (limits::PROTOCOL_MIN, limits::PROTOCOL_MAX),
            client,
        ));
    }
    shared
        .journal
        .record("hello.ok", json!({"conn_id": conn_id, "protocol": high}))?;
    Ok(HelloOutcome::Accepted {
        version: high,
        result: json!({
            "protocol": high,
            "agent": {
                "version": env!("CARGO_PKG_VERSION"),
                "build_sha": option_env!("STAGE_BUILD_SHA").map_or_else(
                    || json!({"status": "unknown", "reason": "not stamped at build"}),
                    |sha| json!(sha),
                ),
            },
            "session_id": shared.session_id,
            "limits": limits::advertised(),
            "conn_id": format!("c{conn_id}"),
        }),
    })
}

fn dispatch(
    shared: &Shared,
    writer: &mut UnixStream,
    request: &Request,
    conn_id: u64,
) -> Result<(), StageError> {
    let started = Instant::now();
    let version = request.v;
    if shared.tainted() {
        return send_error(shared, writer, Some(&request.id), version, &tainted_error());
    }
    let outcome = match request.op.as_str() {
        "session.info" => wire::check_keys(&request.args, &[]).and_then(|()| {
            shared.journal.record(
                "op.start",
                json!({"conn_id": conn_id, "id": request.id, "op": request.op}),
            )?;
            let ctx = OpCtx::new(Duration::from_millis(shared.timeouts.default_op_ms));
            let info = shared.backend.session_info(&ctx)?;
            serde_json::to_value(info).map_err(|error| invariant(format!("encode info: {error}")))
        }),
        _ => Err(StageError::new(
            ErrorCode::RequestUnknownOp,
            Phase::Parse,
            format!("unknown op `{}`", request.op),
        )),
    };
    match outcome {
        Ok(result) => {
            shared.journal.record(
                "op.end",
                json!({"conn_id": conn_id, "id": request.id, "ok": true}),
            )?;
            let elapsed = u64::try_from(started.elapsed().as_millis())
                .map_err(|_| invariant("elapsed time overflow"))?;
            send(
                shared,
                writer,
                wire::ok_frame(&request.id, version, result, elapsed),
            )
        }
        Err(error) => send_error(shared, writer, Some(&request.id), version, &error),
    }
}
