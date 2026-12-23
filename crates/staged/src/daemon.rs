#![allow(clippy::result_large_err)]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use stage_core::api::{
    self, HelloPayload, Limits, OperationDescriptor, RpcRequest, PROTOCOL_VERSION,
};
use stage_core::error::{
    CleanupReport, ErrorCode, ErrorEnvelope, PartialState, Phase, ResidualState, RunContext,
    StageError,
};
use stage_core::events_v2::{EventLog, EventLogConfig, EventV2};
use stage_core::evidence_v2::{EventCategoryV2 as EventCategoryV2Alias, RunResult};
use stage_core::mode::ModeId;
use stage_core::observe::ObservationSource;
use stage_engine::engine::{Engine, RunOutcome};
use stage_engine::platform::{Clock, PlatformBundle};
use stage_engine::roots::EngineRoots;

use crate::idempotency::IdempotencyStore;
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

#[derive(Debug, Default, Serialize, Deserialize)]
struct ApprovalStoreFile {
    schema_version: u32,
    records: Vec<ApprovalRecord>,
}

pub struct DaemonInner {
    pub roots: EngineRoots,
    pub factory: PlatformFactory,
    pub clock: Arc<dyn Clock>,
    pub config: DaemonConfig,
    pub instance_id: String,
    pub started_at_unix: u64,
    pub events: EventLog,
    pub idempotency: IdempotencyStore,
    pub approvals: Mutex<Vec<ApprovalRecord>>,
    pub runs: Mutex<BTreeMap<String, Arc<RunHandle>>>,
    pub run_aliases: Mutex<BTreeMap<String, Arc<RunHandle>>>,
    pub run_counter: AtomicU64,
    pub connections: AtomicUsize,
    pub subscriptions: AtomicUsize,
    pub input_times: Mutex<VecDeque<Instant>>,
    pub shutdown: AtomicBool,
    pub recovery_summary: Mutex<Value>,
}

#[derive(Clone)]
pub struct Daemon {
    pub inner: Arc<DaemonInner>,
}

pub struct RunningDaemon {
    pub inner: Arc<DaemonInner>,
    socket_path: PathBuf,
    join: Option<JoinHandle<()>>,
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

fn approvals_path(roots: &EngineRoots) -> PathBuf {
    roots.state_root.join("approvals-daemon.json")
}

fn load_approvals(roots: &EngineRoots) -> Vec<ApprovalRecord> {
    let path = approvals_path(roots);
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<ApprovalStoreFile>(&text)
        .map(|file| file.records)
        .unwrap_or_default()
}

impl Daemon {
    pub fn new(
        roots: EngineRoots,
        factory: PlatformFactory,
        clock: Arc<dyn Clock>,
        config: DaemonConfig,
    ) -> Result<Self, StageError> {
        let started_at_unix = now_unix(clock.as_ref());
        let instance_id = generate_instance_id(clock.as_ref());
        let events = EventLog::with_config(roots.evidence_root.clone(), config.event_log);
        let tail_marker = events.recover_tail(started_at_unix)?;
        let idempotency = IdempotencyStore::open(
            roots.state_root.join("daemon-idempotency.json"),
            config.limits.max_idempotency_records,
            config.limits.idempotency_ttl_secs,
            started_at_unix,
        )?;
        let approvals = Mutex::new(load_approvals(&roots));
        let inner = Arc::new(DaemonInner {
            roots,
            factory,
            clock,
            config,
            instance_id,
            started_at_unix,
            events,
            idempotency,
            approvals,
            runs: Mutex::new(BTreeMap::new()),
            run_aliases: Mutex::new(BTreeMap::new()),
            run_counter: AtomicU64::new(1),
            connections: AtomicUsize::new(0),
            subscriptions: AtomicUsize::new(0),
            input_times: Mutex::new(VecDeque::new()),
            shutdown: AtomicBool::new(false),
            recovery_summary: Mutex::new(Value::Null),
        });
        let recovery = ops::recover_on_startup(&inner)?;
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
        Ok(Self { inner })
    }

    pub fn start(self, socket_path: Option<PathBuf>) -> Result<RunningDaemon, StageError> {
        let path =
            socket_path.unwrap_or_else(|| self.inner.roots.runtime_root.join("control.sock"));
        let listener = bind_private_socket(&path)?;
        let inner = self.inner.clone();
        let socket_for_thread = path.clone();
        let handle = std::thread::Builder::new()
            .name(String::from("staged-accept"))
            .spawn(move || {
                accept_loop(inner, listener, socket_for_thread);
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
        })
    }
}

fn bind_private_socket(path: &Path) -> Result<UnixListener, StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    stage_core::store::ensure_dir(parent, 0o700)?;
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(daemon_error(
                ErrorCode::DaemonBusy,
                format!("another daemon already listens on {}", path.display()),
            ));
        }
        stage_core::store::remove_file_if_exists(path)?;
    }
    let listener = UnixListener::bind(path).map_err(|error| {
        daemon_error(
            ErrorCode::HostIoError,
            format!("bind control socket {}: {error}", path.display()),
        )
    })?;
    stage_core::store::set_permissions(path, 0o600)?;
    Ok(listener)
}

fn accept_loop(inner: Arc<DaemonInner>, listener: UnixListener, socket_path: PathBuf) {
    for incoming in listener.incoming() {
        if inner.shutdown.load(Ordering::SeqCst) {
            break;
        }
        match incoming {
            Ok(stream) => {
                let client_inner = inner.clone();
                let _ignored = std::thread::Builder::new()
                    .name(String::from("staged-client"))
                    .spawn(move || {
                        client_inner.connections.fetch_add(1, Ordering::SeqCst);
                        serve_connection(client_inner.clone(), stream);
                        client_inner.connections.fetch_sub(1, Ordering::SeqCst);
                    });
            }
            Err(error) => {
                if inner.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let _ignored = error;
            }
        }
    }
    let _ignored = stage_core::store::remove_file_if_exists(&socket_path);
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
    let owner_uid = match stage_core::unix::current_uid() {
        Ok(uid) => uid,
        Err(_) => return,
    };
    let peer_uid = match stage_core::unix::peer_uid(&stream) {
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
    if !stage_core::unix::peer_allowed(peer_uid, owner_uid) {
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
        let response = ops::dispatch(&inner, &request, peer_uid);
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

    pub fn emit_event(&self, event: EventV2) -> Result<EventV2, StageError> {
        let now = self.now();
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
        envelope.with_protocol(PROTOCOL_VERSION, request.id.clone())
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
