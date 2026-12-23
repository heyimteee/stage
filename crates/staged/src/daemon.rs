#![allow(clippy::result_large_err)]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use stage_core::api::{
    self, HelloPayload, Limits, OperationDescriptor, RpcRequest, PROTOCOL_VERSION,
};
use stage_core::error::{
    CleanupReport, ErrorCode, ErrorEnvelope, PartialState, Phase, ResidualState, RunContext,
    StageError,
};
use stage_core::evidence_v2::{
    BackendIdentity, EventCategoryV2 as EventCategoryV2Alias, RunResult,
};
use stage_core::mode::ModeId;
use stage_core::observe::ObservationSource;
use stage_engine::engine::{Engine, RunOutcome};
use stage_engine::platform::{Clock, PlatformBundle};
use stage_engine::roots::EngineRoots;
use stage_platform::events_v2::{EventLog, EventLogConfig, EventV2};

use crate::ops;
use crate::runs::{RunHandle, RunMeta};

pub type PlatformFactory = Arc<dyn Fn(ModeId) -> Result<PlatformBundle, StageError> + Send + Sync>;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub limits: Limits,
    pub event_log: EventLogConfig,
    pub stale_staging_secs: u64,
    pub lease_ttl_secs: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            event_log: EventLogConfig::default(),
            stale_staging_secs: 600,
            lease_ttl_secs: 3600,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    pub requester: String,
    pub status: String,
    pub created_at_unix: u64,
}

const APPROVAL_STORE_SCHEMA_VERSION: u32 = 1;
const APPROVAL_WAL_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Default, Serialize, Deserialize)]
struct ApprovalStoreFile {
    schema_version: u32,
    records: Vec<ApprovalRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ApprovalWalEntry {
    schema_version: u32,
    record: ApprovalRecord,
}

fn validate_approval_record(record: &ApprovalRecord) -> Result<(), StageError> {
    if record.id.trim().is_empty()
        || record.kind.trim().is_empty()
        || record.summary.trim().is_empty()
        || record.requester.trim().is_empty()
        || record.status.trim().is_empty()
    {
        return Err(daemon_error(
            ErrorCode::HostIoError,
            "approval store contains an invalid record",
        ));
    }
    Ok(())
}

pub struct DaemonInner {
    pub roots: EngineRoots,
    pub factory: PlatformFactory,
    pub clock: Arc<dyn Clock>,
    pub config: DaemonConfig,
    pub instance_id: String,
    pub started_at_unix: u64,
    pub events: EventLog,
    pub backend: BackendIdentity,
    pub approvals: Mutex<Vec<ApprovalRecord>>,
    pub runs: Mutex<BTreeMap<String, Arc<RunHandle>>>,
    pub run_aliases: Mutex<BTreeMap<String, Arc<RunHandle>>>,
    pub run_counter: AtomicU64,
    pub connections: AtomicUsize,
    pub in_flight: AtomicUsize,
    pub subscriptions: AtomicUsize,
    pub inflight_mutations: Mutex<BTreeSet<String>>,
    pub inflight_cond: Condvar,
    pub input_times: Mutex<VecDeque<Instant>>,
    pub shutdown: AtomicBool,
    pub recovery_summary: Mutex<Value>,
}

pub struct Daemon {
    pub inner: Arc<DaemonInner>,
    singleton_lock: Option<stage_platform::store::LockGuard>,
}

pub struct RunningDaemon {
    pub inner: Arc<DaemonInner>,
    socket_path: PathBuf,
    join: Option<JoinHandle<()>>,
    _singleton_lock: Option<stage_platform::store::LockGuard>,
}

impl RunningDaemon {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn inner(&self) -> Arc<DaemonInner> {
        self.inner.clone()
    }

    pub fn join(mut self) -> std::thread::Result<()> {
        if let Some(handle) = self.join.take() {
            handle.join()
        } else {
            Ok(())
        }
    }

    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        let _ignored = UnixStream::connect(&self.socket_path);
        if let Some(handle) = self.join.take() {
            let _ignored = handle.join();
        }
    }
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn daemon_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Preflight, message)
}

fn now_unix(clock: &dyn Clock) -> u64 {
    clock.now_unix()
}

fn generate_instance_id(clock: &dyn Clock) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("daemon-{}-{}", clock.now_unix(), nanos)
}

pub(crate) fn approvals_path(roots: &EngineRoots) -> PathBuf {
    roots.state_root.join("approvals-daemon.json")
}

pub(crate) fn approvals_wal_path(roots: &EngineRoots) -> PathBuf {
    roots.state_root.join("approvals-daemon.wal")
}

fn apply_approval_record(records: &mut Vec<ApprovalRecord>, record: ApprovalRecord) {
    if let Some(existing) = records.iter_mut().find(|item| item.id == record.id) {
        *existing = record;
    } else {
        records.push(record);
    }
}

fn load_approvals(roots: &EngineRoots) -> Result<Vec<ApprovalRecord>, StageError> {
    let path = approvals_path(roots);
    let mut records = Vec::new();
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let file: ApprovalStoreFile = serde_json::from_str(&text).map_err(|error| {
                daemon_error(
                    ErrorCode::HostIoError,
                    format!("parse approval store {}: {error}", path.display()),
                )
            })?;
            if file.schema_version != APPROVAL_STORE_SCHEMA_VERSION {
                return Err(daemon_error(
                    ErrorCode::HostIoError,
                    format!(
                        "approval store {} has unsupported schema_version {}",
                        path.display(),
                        file.schema_version
                    ),
                ));
            }
            for record in file.records {
                validate_approval_record(&record)?;
                apply_approval_record(&mut records, record);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(daemon_error(
                ErrorCode::HostIoError,
                format!("read approval store {}: {error}", path.display()),
            ))
        }
    }
    let wal_path = approvals_wal_path(roots);
    match std::fs::read_to_string(&wal_path) {
        Ok(text) => {
            for (index, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let entry: ApprovalWalEntry = serde_json::from_str(trimmed).map_err(|error| {
                    daemon_error(
                        ErrorCode::HostIoError,
                        format!(
                            "parse approval WAL {} line {}: {error}",
                            wal_path.display(),
                            index + 1
                        ),
                    )
                })?;
                if entry.schema_version != APPROVAL_WAL_SCHEMA_VERSION {
                    return Err(daemon_error(
                        ErrorCode::HostIoError,
                        format!(
                            "approval WAL {} line {} has unsupported schema_version {}",
                            wal_path.display(),
                            index + 1,
                            entry.schema_version
                        ),
                    ));
                }
                validate_approval_record(&entry.record)?;
                apply_approval_record(&mut records, entry.record);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(daemon_error(
                ErrorCode::HostIoError,
                format!("read approval WAL {}: {error}", wal_path.display()),
            ))
        }
    }
    Ok(records)
}

fn probe_backend_identity(factory: &PlatformFactory) -> Result<BackendIdentity, StageError> {
    let mut last_error: Option<StageError> = None;
    for mode in [ModeId::Twin, ModeId::Shadow, ModeId::Bare] {
        match factory(mode) {
            Ok(bundle) => return Ok(bundle.info.backend()),
            Err(error) => {
                if last_error.is_none() {
                    last_error = Some(error);
                }
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        daemon_error(
            ErrorCode::CapabilityModeUnavailable,
            "no platform backend is available for staged",
        )
    }))
}

impl Daemon {
    pub fn new(
        roots: EngineRoots,
        factory: PlatformFactory,
        clock: Arc<dyn Clock>,
        config: DaemonConfig,
    ) -> Result<Self, StageError> {
        stage_platform::store::ensure_private_dir(&roots.state_root)?;
        let lock_path = roots.state_root.join("daemon.lock");
        let mut singleton_lock = None;
        for attempt in 0..20 {
            match stage_platform::store::try_lock_exclusive(&lock_path)? {
                Some(lock) => {
                    singleton_lock = Some(lock);
                    break;
                }
                None if attempt == 19 => {
                    return Err(daemon_error(
                        ErrorCode::DaemonBusy,
                        format!(
                            "another staged daemon already holds the state root lock {}",
                            lock_path.display()
                        ),
                    ));
                }
                None => clock.sleep_ms(5),
            }
        }
        let singleton_lock = singleton_lock.ok_or_else(|| {
            daemon_error(
                ErrorCode::DaemonBusy,
                format!(
                    "another staged daemon already holds the state root lock {}",
                    lock_path.display()
                ),
            )
        })?;
        let started_at_unix = now_unix(clock.as_ref());
        let instance_id = generate_instance_id(clock.as_ref());
        let events = EventLog::with_config(roots.evidence_root.clone(), config.event_log);
        let tail_marker = events.recover_tail(started_at_unix)?;
        let backend = probe_backend_identity(&factory)?;
        let approvals = Mutex::new(load_approvals(&roots)?);
        let inner = Arc::new(DaemonInner {
            roots,
            factory,
            clock,
            config,
            instance_id,
            started_at_unix,
            events,
            backend,
            approvals,
            runs: Mutex::new(BTreeMap::new()),
            run_aliases: Mutex::new(BTreeMap::new()),
            run_counter: AtomicU64::new(1),
            connections: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            subscriptions: AtomicUsize::new(0),
            inflight_mutations: Mutex::new(BTreeSet::new()),
            inflight_cond: Condvar::new(),
            input_times: Mutex::new(VecDeque::new()),
            shutdown: AtomicBool::new(false),
            recovery_summary: Mutex::new(Value::Null),
        });
        let recovery = ops::recover_on_startup(&inner)?;
        ops::resolve_pending_mutations(&inner)?;
        let restart_needed = tail_marker.is_some()
            || !recovery.recovered_staging.is_empty()
            || !recovery.recovered_operations.is_empty()
            || !recovery.skipped.is_empty()
            || !recovery.errors.is_empty();
        let recovery_value = serde_json::to_value(&recovery).unwrap_or(Value::Null);
        {
            let mut summary = inner
                .recovery_summary
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *summary = recovery_value.clone();
        }
        inner.emit_event(
            EventV2::new(
                started_at_unix,
                0,
                "daemon.started",
                EventCategoryV2Alias::System,
                "staged started and reconciled durable state",
            )
            .with_data(json!({
                "pid": std::process::id(),
                "instance_id": inner.instance_id,
                "protocol_version": PROTOCOL_VERSION,
                "backend": inner.backend,
                "backend_kind": inner.backend.kind,
                "recovered_operations": recovery.recovered_operations.len(),
                "recovered_staging": recovery.recovered_staging.len(),
                "recovery_errors": recovery.errors.len(),
            })),
        )?;
        if restart_needed {
            inner.emit_event(
                EventV2::new(
                    started_at_unix,
                    0,
                    "daemon.restarted",
                    EventCategoryV2Alias::System,
                    "daemon restart reconciled persisted runs and staging",
                )
                .with_data(json!({
                    "instance_id": inner.instance_id,
                    "backend": inner.backend,
                    "backend_kind": inner.backend.kind,
                    "recovery": recovery_value,
                    "tail_recovered": tail_marker.is_some(),
                })),
            )?;
            for op in &recovery.recovered_operations {
                let ok = op.errors.is_empty();
                inner.emit_event(
                    EventV2::new(
                        started_at_unix,
                        0,
                        "run.reconciled",
                        EventCategoryV2Alias::Run,
                        format!(
                            "reconciled interrupted operation {} without re-execution",
                            op.run_id
                        ),
                    )
                    .with_ok(ok)
                    .with_stage(Some(op.stage.clone()))
                    .with_run(Some(op.run_id.clone()), None)
                    .with_data(serde_json::to_value(op).unwrap_or(Value::Null)),
                )?;
            }
        }
        Ok(Self {
            inner,
            singleton_lock: Some(singleton_lock),
        })
    }

    pub fn start(mut self, socket_path: Option<PathBuf>) -> Result<RunningDaemon, StageError> {
        let path =
            socket_path.unwrap_or_else(|| self.inner.roots.runtime_root.join("control.sock"));
        let (listener, identity) = bind_private_socket(&path)?;
        let inner = self.inner.clone();
        let socket_for_thread = path.clone();
        let handle = std::thread::Builder::new()
            .name(String::from("staged-accept"))
            .spawn(move || {
                accept_loop(inner, listener, socket_for_thread, identity);
            })
            .map_err(|error| {
                daemon_error(
                    ErrorCode::HostIoError,
                    format!("spawn daemon accept thread: {error}"),
                )
            })?;
        Ok(RunningDaemon {
            inner: self.inner,
            socket_path: path,
            join: Some(handle),
            _singleton_lock: self.singleton_lock.take(),
        })
    }
}

fn bind_private_socket(
    path: &Path,
) -> Result<(UnixListener, stage_platform::unix::SocketIdentity), StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    stage_platform::store::ensure_private_dir(parent)?;
    let owner_uid = stage_platform::unix::current_uid()?;
    if let Some(existing) = stage_platform::unix::socket_identity(path)? {
        if existing.uid != owner_uid {
            return Err(daemon_error(
                ErrorCode::PolicyPeerDenied,
                format!(
                    "refusing to replace control socket {} owned by uid {} (daemon uid {owner_uid})",
                    path.display(),
                    existing.uid
                ),
            ));
        }
        match UnixStream::connect(path) {
            Ok(_) => {
                return Err(daemon_error(
                    ErrorCode::DaemonBusy,
                    format!("another daemon already listens on {}", path.display()),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                let again = stage_platform::unix::socket_identity(path)?;
                if again != Some(existing) {
                    return Err(daemon_error(
                        ErrorCode::DaemonBusy,
                        format!(
                            "control socket {} changed while checking staleness",
                            path.display()
                        ),
                    ));
                }
                stage_platform::store::remove_file_if_exists(path)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(daemon_error(
                    ErrorCode::HostIoError,
                    format!(
                        "cannot verify existing control socket {}: {error}",
                        path.display()
                    ),
                ));
            }
        }
    }
    let listener =
        stage_platform::unix::with_private_umask(|| UnixListener::bind(path)).map_err(|error| {
            daemon_error(
                ErrorCode::HostIoError,
                format!("bind control socket {}: {error}", path.display()),
            )
        })?;
    let identity = stage_platform::unix::socket_identity(path)?.ok_or_else(|| {
        daemon_error(
            ErrorCode::HostIoError,
            format!("bound control socket {} is missing", path.display()),
        )
    })?;
    if identity.uid != owner_uid {
        return Err(daemon_error(
            ErrorCode::PolicyPeerDenied,
            format!(
                "bound control socket {} has unexpected owner uid {}",
                path.display(),
                identity.uid
            ),
        ));
    }
    stage_platform::unix::set_file_permissions(path, 0o600)?;
    Ok((listener, identity))
}

fn accept_loop(
    inner: Arc<DaemonInner>,
    listener: UnixListener,
    socket_path: PathBuf,
    identity: stage_platform::unix::SocketIdentity,
) {
    for incoming in listener.incoming() {
        if inner.shutdown.load(Ordering::SeqCst) {
            break;
        }
        match incoming {
            Ok(stream) => {
                let max_connections = inner
                    .config
                    .limits
                    .max_in_flight_requests
                    .max(1)
                    .saturating_add(inner.config.limits.max_subscriptions.max(1));
                let active = inner.connections.fetch_add(1, Ordering::SeqCst) + 1;
                if active > max_connections {
                    inner.connections.fetch_sub(1, Ordering::SeqCst);
                    let mut stream = stream;
                    let request = blank_request("hello");
                    let mut error = daemon_error(
                        ErrorCode::DaemonRateLimited,
                        format!("connection limit of {max_connections} reached"),
                    );
                    error = error.with_conditional_retry(
                        1,
                        Vec::new(),
                        "close an idle connection or subscription and retry",
                    );
                    error.details = json!({"retry_after_ms": 1000, "limit": max_connections});
                    let envelope = inner.failure_envelope(
                        "hello",
                        &request,
                        None,
                        vec![error],
                        None,
                        None,
                        None,
                    );
                    let _ignored = write_json_line(&mut stream, &api::envelope_json(&envelope));
                    continue;
                }
                let client_inner = inner.clone();
                let spawn = std::thread::Builder::new()
                    .name(String::from("staged-client"))
                    .spawn(move || {
                        serve_connection(client_inner.clone(), stream);
                        client_inner.connections.fetch_sub(1, Ordering::SeqCst);
                    });
                if spawn.is_err() {
                    inner.connections.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(error) => {
                if inner.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let _ignored = error;
            }
        }
    }
    if stage_platform::unix::socket_identity(&socket_path)
        .ok()
        .flatten()
        == Some(identity)
    {
        let _ignored = stage_platform::store::remove_file_if_exists(&socket_path);
    }
}

enum LineRead {
    Line(String),
    TooLong,
    Eof,
}

fn read_line_capped(
    reader: &mut BufReader<UnixStream>,
    max_bytes: usize,
) -> std::io::Result<LineRead> {
    let mut out = Vec::new();
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            if out.is_empty() {
                return Ok(LineRead::Eof);
            }
            return Ok(LineRead::Line(String::from_utf8_lossy(&out).into_owned()));
        }
        if let Some(index) = buffer.iter().position(|byte| *byte == b'\n') {
            if out.len().saturating_add(index) > max_bytes {
                reader.consume(index + 1);
                return Ok(LineRead::TooLong);
            }
            out.extend_from_slice(&buffer[..index]);
            reader.consume(index + 1);
            return Ok(LineRead::Line(String::from_utf8_lossy(&out).into_owned()));
        }
        let available = buffer.len();
        if out.len().saturating_add(available) > max_bytes {
            reader.consume(available);
            return Ok(LineRead::TooLong);
        }
        out.extend_from_slice(buffer);
        reader.consume(available);
    }
}

fn write_json_line(stream: &mut UnixStream, value: &Value) -> bool {
    let Ok(text) = serde_json::to_string(value) else {
        return false;
    };
    if stream.write_all(text.as_bytes()).is_err() {
        return false;
    }
    if stream.write_all(b"\n").is_err() {
        return false;
    }
    stream.flush().is_ok()
}

fn request_id_from_raw(value: &Value) -> Option<String> {
    match value.get("id") {
        Some(Value::String(text)) => Some(text.clone()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    }
}

fn serve_connection(inner: Arc<DaemonInner>, stream: UnixStream) {
    let owner_uid = match stage_platform::unix::current_uid() {
        Ok(uid) => uid,
        Err(_) => return,
    };
    let peer_uid = match stage_platform::unix::peer_uid(&stream) {
        Ok(uid) => uid,
        Err(error) => {
            let mut stream = stream;
            let envelope = inner.failure_envelope(
                "hello",
                &RpcRequest {
                    op: String::from("hello"),
                    id: None,
                    protocol_version: Some(PROTOCOL_VERSION),
                    idempotency_key: None,
                    owner: None,
                    correlation_id: None,
                    request_id: None,
                    params: json!({}),
                },
                None,
                vec![error],
                None,
                None,
                None,
            );
            let _ignored = write_json_line(&mut stream, &api::envelope_json(&envelope));
            return;
        }
    };
    if !stage_platform::unix::peer_allowed(peer_uid, owner_uid) {
        let mut stream = stream;
        let error = daemon_error(
            ErrorCode::PolicyPeerDenied,
            format!("peer uid {peer_uid} is not allowed to control this daemon"),
        );
        let envelope = inner.failure_envelope(
            "hello",
            &RpcRequest {
                op: String::from("hello"),
                id: None,
                protocol_version: Some(PROTOCOL_VERSION),
                idempotency_key: None,
                owner: None,
                correlation_id: None,
                request_id: None,
                params: json!({}),
            },
            None,
            vec![error],
            None,
            None,
            None,
        );
        let _ignored = write_json_line(&mut stream, &api::envelope_json(&envelope));
        return;
    }
    let Ok(read_stream) = stream.try_clone() else {
        return;
    };
    let mut writer = stream;
    let mut reader = BufReader::new(read_stream);
    let max_bytes = inner.config.limits.max_request_bytes;
    let mut authenticated = false;
    loop {
        let line = match read_line_capped(&mut reader, max_bytes) {
            Ok(LineRead::Line(line)) => line,
            Ok(LineRead::Eof) => break,
            Ok(LineRead::TooLong) => {
                let error = daemon_error(
                    ErrorCode::RequestInvalid,
                    format!("request frame exceeds max_request_bytes {max_bytes}"),
                );
                let request = blank_request("request");
                let envelope = inner.failure_envelope(
                    "request",
                    &request,
                    None,
                    vec![error],
                    None,
                    None,
                    None,
                );
                let _ignored = write_json_line(&mut writer, &api::envelope_json(&envelope));
                break;
            }
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(error) => {
                let request = blank_request("request");
                let envelope = inner.failure_envelope(
                    "request",
                    &request,
                    None,
                    vec![daemon_error(
                        ErrorCode::RequestInvalid,
                        format!("malformed JSON request: {error}"),
                    )],
                    None,
                    None,
                    None,
                );
                let _ignored = write_json_line(&mut writer, &api::envelope_json(&envelope));
                break;
            }
        };
        let op_name = value
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let request_id = request_id_from_raw(&value);
        if !authenticated {
            if op_name != "hello" {
                let request = blank_request(if op_name.is_empty() {
                    "request"
                } else {
                    &op_name
                });
                let error = daemon_error(
                    ErrorCode::DaemonProtocolUnsupported,
                    format!("hello handshake is required before operation '{op_name}'"),
                );
                let mut envelope = inner.failure_envelope(
                    if op_name.is_empty() {
                        "hello"
                    } else {
                        &op_name
                    },
                    &request,
                    None,
                    vec![error],
                    None,
                    None,
                    None,
                );
                envelope.id = request_id;
                let _ignored = write_json_line(&mut writer, &api::envelope_json(&envelope));
                break;
            }
            match api::parse_hello(&value) {
                Ok(hello) => {
                    if hello.protocol_version != PROTOCOL_VERSION {
                        let error =
                            api::protocol_error(&[PROTOCOL_VERSION], hello.protocol_version);
                        let request = blank_request("hello");
                        let mut envelope = inner.failure_envelope(
                            "hello",
                            &request,
                            None,
                            vec![error],
                            None,
                            None,
                            None,
                        );
                        envelope.id = request_id;
                        let _ignored = write_json_line(&mut writer, &api::envelope_json(&envelope));
                        break;
                    }
                    let response = inner.hello_response(request_id);
                    if !write_json_line(&mut writer, &response) {
                        break;
                    }
                    authenticated = true;
                }
                Err(error) => {
                    let request = blank_request("hello");
                    let mut envelope = inner.failure_envelope(
                        "hello",
                        &request,
                        None,
                        vec![error],
                        None,
                        None,
                        None,
                    );
                    envelope.id = request_id;
                    let _ignored = write_json_line(&mut writer, &api::envelope_json(&envelope));
                    break;
                }
            }
            continue;
        }
        let request = match api::parse_request(&value) {
            Ok(request) => request,
            Err(error) => {
                let request = blank_request(if op_name.is_empty() {
                    "request"
                } else {
                    &op_name
                });
                let mut envelope = inner.failure_envelope(
                    if op_name.is_empty() {
                        "request"
                    } else {
                        &op_name
                    },
                    &request,
                    None,
                    vec![error],
                    None,
                    None,
                    None,
                );
                envelope.id = request_id;
                let _ignored = write_json_line(&mut writer, &api::envelope_json(&envelope));
                break;
            }
        };
        if let Some(protocol) = request.protocol_version {
            if protocol != PROTOCOL_VERSION {
                let error = api::protocol_error(&[PROTOCOL_VERSION], protocol);
                let envelope = inner.failure_envelope(
                    &request.op,
                    &request,
                    None,
                    vec![error],
                    None,
                    None,
                    None,
                );
                let _ignored = write_json_line(&mut writer, &api::envelope_json(&envelope));
                break;
            }
        }
        if request.op == "hello" {
            let response = inner.hello_response(request.id.clone());
            if !write_json_line(&mut writer, &response) {
                break;
            }
            continue;
        }
        if request.op == "events.subscribe" {
            ops::serve_subscription(&inner, &mut writer, &request);
            break;
        }
        let max_in_flight = inner.config.limits.max_in_flight_requests.max(1);
        let previous = inner.in_flight.fetch_add(1, Ordering::SeqCst);
        if previous >= max_in_flight {
            inner.in_flight.fetch_sub(1, Ordering::SeqCst);
            let mut error = daemon_error(
                ErrorCode::DaemonRateLimited,
                format!("in-flight request limit of {max_in_flight} reached"),
            );
            error = error.with_conditional_retry(
                1,
                Vec::new(),
                "wait for in-flight work to finish before retrying",
            );
            error.details = json!({"retry_after_ms": 1000, "limit": max_in_flight});
            let response =
                inner.failure_envelope(&request.op, &request, None, vec![error], None, None, None);
            if !write_json_line(&mut writer, &api::envelope_json(&response)) {
                break;
            }
            continue;
        }
        let response = {
            struct InFlightGuard<'a>(&'a AtomicUsize);
            impl Drop for InFlightGuard<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _guard = InFlightGuard(&inner.in_flight);
            ops::dispatch(&inner, &request, peer_uid)
        };
        if !write_json_line(&mut writer, &response) {
            break;
        }
    }
}

fn blank_request(op: &str) -> RpcRequest {
    RpcRequest {
        op: op.to_owned(),
        id: None,
        protocol_version: Some(PROTOCOL_VERSION),
        idempotency_key: None,
        owner: None,
        correlation_id: None,
        request_id: None,
        params: json!({}),
    }
}

impl DaemonInner {
    pub fn now(&self) -> u64 {
        self.clock.now_unix()
    }

    pub fn engine_for(&self, mode: ModeId) -> Result<Engine, StageError> {
        let bundle = (self.factory)(mode)?;
        Ok(Engine::new(self.roots.clone(), bundle))
    }

    pub fn hello_response(&self, request_id: Option<String>) -> Value {
        let ops = {
            let mut names = vec![String::from("hello")];
            names.extend(api::operation_names().into_iter().map(str::to_owned));
            names
        };
        let payload = HelloPayload {
            protocol_version: PROTOCOL_VERSION,
            min_supported: api::MIN_SUPPORTED_PROTOCOL_VERSION,
            daemon_instance_id: self.instance_id.clone(),
            backend: self.backend.clone(),
            backend_kind: self.backend.kind.clone(),
            schemas: api::schemas(),
            capabilities: api::capabilities(),
            ops,
            limits: self.config.limits.clone(),
            modes: ops::modes_summary(self),
        };
        let payload_value = serde_json::to_value(&payload).unwrap_or(Value::Null);
        let envelope = ErrorEnvelope::success(
            RunContext::new("", "hello"),
            payload_value.clone(),
            CleanupReport::not_required(),
        )
        .with_backend(self.backend.clone())
        .with_protocol(PROTOCOL_VERSION, request_id);
        let mut value = api::envelope_json(&envelope);
        if let Some(object) = value.as_object_mut() {
            if let Some(payload_obj) = payload_value.as_object() {
                for (key, item) in payload_obj {
                    if key != "protocol_version" {
                        object.insert(key.clone(), item.clone());
                    }
                }
            }
        }
        if let Some(object) = value.as_object_mut() {
            object.insert(String::from("protocol_version"), json!(PROTOCOL_VERSION));
        }
        value
    }

    pub fn emit_event(&self, mut event: EventV2) -> Result<EventV2, StageError> {
        let now = self.now();
        let backend_kind = self.backend.kind.clone();
        let backend = serde_json::to_value(&self.backend).unwrap_or(Value::Null);
        event.backend = Some(self.backend.clone());
        match &mut event.data {
            Value::Object(object) => {
                object.insert(String::from("backend"), backend);
                object.insert(String::from("backend_kind"), json!(backend_kind));
            }
            Value::Null => {
                event.data = json!({"backend": backend, "backend_kind": backend_kind});
            }
            other => {
                *other = json!({
                    "value": other.clone(),
                    "backend": backend,
                    "backend_kind": backend_kind,
                });
            }
        }
        self.events.append(event, now).map_err(event_log_error)
    }

    pub fn last_event_seq(&self) -> u64 {
        self.events.last_seq()
    }

    pub fn success_envelope(
        &self,
        operation: &str,
        request: &RpcRequest,
        run_id: Option<String>,
        result: Value,
    ) -> ErrorEnvelope {
        let run_id = run_id.unwrap_or_default();
        let ctx = api::context_for(operation, request, &run_id);
        ErrorEnvelope::success(ctx, result, CleanupReport::not_required())
            .with_backend(self.backend.clone())
            .with_protocol(PROTOCOL_VERSION, request.id.clone())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn failure_envelope(
        &self,
        op: &str,
        request: &RpcRequest,
        run_id: Option<String>,
        errors: Vec<StageError>,
        cleanup: Option<CleanupReport>,
        partial_state: Option<PartialState>,
        result: Option<Value>,
    ) -> ErrorEnvelope {
        let run_id = run_id.unwrap_or_else(|| {
            request
                .params
                .get("run_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        });
        let mut ctx = api::context_for(op, request, &run_id);
        ctx.operation = op.to_owned();
        let has_cleanup_failure = errors
            .iter()
            .any(|error| error.class == stage_core::error::ErrorClass::CleanupFailure);
        let cleanup = cleanup.unwrap_or_else(|| {
            if has_cleanup_failure {
                CleanupReport::failed(Vec::new(), ResidualState::default())
            } else {
                CleanupReport::not_required()
            }
        });
        let partial_state = partial_state.unwrap_or_else(|| {
            if has_cleanup_failure {
                PartialState::present(
                    "cleanup or recovery did not verify residual state",
                    vec![String::from("stage.up"), String::from("stage.test")],
                )
            } else {
                PartialState::none()
            }
        });
        let envelope = match result {
            Some(result) => ErrorEnvelope::failure_with(
                ctx,
                errors,
                cleanup,
                partial_state,
                Vec::new(),
                stage_core::error::EvidenceRef::default(),
                Some(result),
            ),
            None => ErrorEnvelope::failure(ctx, errors, cleanup, partial_state),
        };
        envelope
            .with_backend(self.backend.clone())
            .with_protocol(PROTOCOL_VERSION, request.id.clone())
    }

    pub fn error_envelope(
        &self,
        descriptor: &OperationDescriptor,
        request: &RpcRequest,
        error: StageError,
    ) -> ErrorEnvelope {
        self.failure_envelope(
            descriptor.name,
            request,
            None,
            vec![error],
            None,
            None,
            None,
        )
    }
}

pub fn event_log_error(error: StageError) -> StageError {
    if error.code == ErrorCode::DaemonEventLogUnavailable {
        error
    } else {
        let mut wrapped = StageError::new(
            ErrorCode::DaemonEventLogUnavailable,
            Phase::Report,
            error.message,
        );
        wrapped.details = error.details;
        wrapped
    }
}

pub fn outcome_status_label(outcome: &RunOutcome) -> (String, String, i32) {
    let result = outcome.verdict.result;
    let status = if outcome.verdict.result == RunResult::Cancelled {
        String::from("cancelled")
    } else if outcome.envelope.ok {
        String::from("completed")
    } else if outcome.cleanup.status == stage_core::error::CleanupStatus::Failed {
        String::from("cleanup_failed")
    } else {
        String::from("failed")
    };
    (status, result.as_str().to_owned(), outcome.verdict.rc)
}

#[allow(clippy::too_many_arguments)]
pub fn run_meta_for(
    run_id: &str,
    operation: &str,
    stage: &str,
    mode: Option<ModeId>,
    modes: Vec<ModeId>,
    owner: &str,
    started_at_unix: u64,
    timeout_ms: Option<u64>,
    selection: Vec<String>,
    idempotency_key: Option<String>,
) -> RunMeta {
    RunMeta {
        run_id: run_id.to_owned(),
        parent_run_id: None,
        operation: operation.to_owned(),
        stage: stage.to_owned(),
        mode: mode.map(|item| item.to_string()),
        modes: modes.into_iter().map(|item| item.to_string()).collect(),
        owner: owner.to_owned(),
        started_at_unix,
        timeout_ms,
        selection,
        idempotency_key,
    }
}

#[allow(dead_code)]
fn _assert_observation_source_used(_: ObservationSource) {}
