use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use stage_core::api::{
    self, HelloPayload, Limits, OperationDescriptor, RpcRequest, PROTOCOL_VERSION,
};
use stage_core::durable;
use stage_core::error::{
    CleanupReport, ErrorCode, ErrorEnvelope, PartialState, Phase, ResidualState, RunContext,
    StageError,
};
use stage_core::evidence_v2::{
    BackendIdentity, EventCategoryV2 as EventCategoryV2Alias, RunResult,
};
use stage_core::metrics::{MetricsGauges, MetricsState};
use stage_core::mode::ModeId;
use stage_engine::engine::{Engine, RunOutcome};
use stage_engine::platform::{Clock, PlatformBundle};
use stage_engine::roots::EngineRoots;
use stage_platform::daemon_log::DaemonLog;
use stage_platform::events_v2::{EventLog, EventLogConfig, EventV2};

use crate::ops;
use crate::runs::{RunHandle, RunMeta};
use stage_platform::approvals::load_approvals;
pub use stage_platform::approvals::ApprovalRecord;

pub type PlatformFactory = Arc<dyn Fn(ModeId) -> Result<PlatformBundle, StageError> + Send + Sync>;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub limits: Limits,
    pub event_log: EventLogConfig,
    pub stale_staging_secs: u64,
    pub lease_ttl_secs: u64,
    pub viewer_reattach_grace_ms: u64,
    pub install_layout: Option<PathBuf>,
    pub log_max_bytes: u64,
    pub log_max_files: usize,
    /// Background health snapshot cadence in milliseconds (default 5000).
    pub health_refresh_ms: u64,
    /// Slower full evidence-tree rescan interval in milliseconds (default 60000). Must be at
    /// least the health cadence; external tamper surfaces at this interval or on `--deep`.
    pub evidence_rescan_ms: u64,
    /// Optional injected boundary redactor for tests/embedding. Defaults to the configured
    /// boundary redactor when omitted.
    pub redactor: Option<stage_core::redact::Redactor>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            event_log: EventLogConfig::default(),
            stale_staging_secs: 600,
            lease_ttl_secs: 3600,
            viewer_reattach_grace_ms: 5_000,
            install_layout: None,
            log_max_bytes: stage_platform::daemon_log::DEFAULT_LOG_MAX_BYTES,
            log_max_files: stage_platform::daemon_log::DEFAULT_LOG_MAX_FILES,
            health_refresh_ms: 5_000,
            evidence_rescan_ms: 60_000,
            redactor: None,
        }
    }
}

/// Stamped wire response. The inner value is private so responses can only be created
/// through `DaemonInner::finalize_response`, which attaches the selected backend.
#[derive(Debug, Clone)]
pub struct DaemonResponse(Value);

impl DaemonResponse {
    pub fn as_value(&self) -> &Value {
        &self.0
    }

    pub fn into_value(self) -> Value {
        self.0
    }

    fn value_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}

pub(crate) fn stamp_backend_map(
    backend: &BackendIdentity,
    object: &mut serde_json::Map<String, Value>,
) -> Result<(), StageError> {
    object.insert(String::from("backend"), ops::json_value(backend)?);
    object.insert(String::from("backend_kind"), json!(backend.kind));
    Ok(())
}

pub(crate) fn stamp_envelope_backend(backend: &BackendIdentity, envelope: &mut ErrorEnvelope) {
    envelope.backend = Some(backend.clone());
    envelope.backend_kind = Some(backend.kind.clone());
}

/// Cached evidence inventory maintained by daemon mutation paths and refreshed by
/// slower full rescans. Health cadence reads this without walking the evidence tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceInventory {
    pub schema_version: u32,
    pub bundles: usize,
    pub twin: usize,
    pub shadow: usize,
    pub bare: usize,
    pub composite: usize,
    pub bytes: u64,
    /// First entries only (bounded); the `*_total` fields carry the real counts.
    pub invalid: Vec<String>,
    pub unreadable: Vec<String>,
    pub symlinks: Vec<String>,
    #[serde(default)]
    pub invalid_total: usize,
    #[serde(default)]
    pub unreadable_total: usize,
    #[serde(default)]
    pub symlinks_total: usize,
    pub scanned_at_unix: u64,
    pub deep: bool,
    #[serde(default)]
    pub error: Option<String>,
    /// Bumped by every delta and committed scan; a scan only commits if unchanged.
    #[serde(default)]
    pub generation: u64,
    /// Set when a mutation's effect is not tracked as a delta; the next cadence rescans.
    #[serde(default)]
    pub dirty: bool,
    #[serde(default)]
    pub root: String,
}

impl Default for EvidenceInventory {
    fn default() -> Self {
        Self {
            schema_version: 1,
            bundles: 0,
            twin: 0,
            shadow: 0,
            bare: 0,
            composite: 0,
            bytes: 0,
            invalid: Vec::new(),
            unreadable: Vec::new(),
            symlinks: Vec::new(),
            invalid_total: 0,
            unreadable_total: 0,
            symlinks_total: 0,
            scanned_at_unix: 0,
            deep: false,
            error: None,
            generation: 0,
            dirty: false,
            root: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingRecovery {
    pub op_id: String,
    pub op_kind: String,
    pub stage: String,
    pub run_id: String,
    pub mode: String,
    pub last_phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundary: Option<String>,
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
    pub redactor: stage_core::redact::Redactor,
    pub approvals: Mutex<Vec<ApprovalRecord>>,
    pub runs: Mutex<BTreeMap<String, Arc<RunHandle>>>,
    pub run_aliases: Mutex<BTreeMap<String, Arc<RunHandle>>>,
    pub run_counter: AtomicU64,
    pub connections: AtomicUsize,
    pub in_flight: AtomicUsize,
    pub subscriptions: AtomicUsize,
    pub subscriptions_changed: (Mutex<()>, Condvar),
    pub inflight_mutations: Mutex<BTreeSet<String>>,
    pub inflight_cond: Condvar,
    pub input_times: Mutex<VecDeque<u64>>,
    pub shutdown: AtomicBool,
    pub health_refresh_lock: Mutex<()>,
    pub health_refresh_cond: Condvar,
    pub evidence_inventory: Mutex<EvidenceInventory>,
    pub evidence_scan_count: AtomicU64,
    pub evidence_scan_lock: Mutex<()>,
    pub evidence_full_scan_attempt_ms: AtomicU64,
    pub recovery_summary: Mutex<Value>,
    pub pending_recovery: Mutex<BTreeMap<String, PendingRecovery>>,
    pub recovery_gate: Mutex<()>,
    pub metrics: Mutex<MetricsState>,
    pub daemon_log: DaemonLog,
    pub connections_total: AtomicU64,
    pub reconnects_total: AtomicU64,
    pub event_append_errors: AtomicU64,
}

pub struct Daemon {
    pub inner: Arc<DaemonInner>,
    singleton_lock: Option<stage_platform::store::LockGuard>,
}

pub struct RunningDaemon {
    pub inner: Arc<DaemonInner>,
    socket_path: PathBuf,
    join: Option<JoinHandle<()>>,
    health_join: Option<JoinHandle<()>>,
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
        {
            let _guard = self
                .inner
                .health_refresh_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.inner.health_refresh_cond.notify_all();
        }
        stage_core::error::best_effort(
            UnixStream::connect(&self.socket_path),
            "daemon.shutdown_wake",
        );
        if let Some(handle) = self.join.take() {
            if handle.join().is_err() {
                eprintln!("staged: daemon accept thread panicked during shutdown");
            }
        }
        if let Some(handle) = self.health_join.take() {
            if handle.join().is_err() {
                eprintln!("staged: daemon health refresh thread panicked during shutdown");
            }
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

fn load_restart_count(state_root: &Path) -> Result<u64, StageError> {
    let path = state_root.join("metrics-state.json");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(daemon_error(
                ErrorCode::HostIoError,
                format!("read metrics state {}: {error}", path.display()),
            ))
        }
    };
    let value: Value = serde_json::from_str(&text).map_err(|error| {
        daemon_error(
            ErrorCode::HarnessEvidenceSchemaInvalid,
            format!("invalid metrics state {}: {error}", path.display()),
        )
    })?;
    Ok(value
        .get("restart_count")
        .and_then(Value::as_u64)
        .unwrap_or(0))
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
        validate_health_intervals(&config)?;
        config
            .limits
            .validate()
            .map_err(|reason| daemon_error(ErrorCode::ConfigUsageInvalid, reason))?;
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
        let redactor = match config.redactor.clone() {
            Some(redactor) => redactor,
            None => {
                return Err(StageError::new(
                    ErrorCode::ConfigInvalidToml,
                    Phase::Preflight,
                    "daemon requires the configured redactor loaded at process start",
                ))
            }
        };
        let events = EventLog::with_config(
            roots.evidence_root.clone(),
            config.event_log,
            redactor.clone(),
        );
        let tail_marker = events.recover_tail(started_at_unix)?;
        let backend = probe_backend_identity(&factory)?;
        let approvals = Mutex::new(load_approvals(&roots.state_root)?);
        let daemon_log = DaemonLog::new(
            &roots.state_root,
            config.log_max_bytes,
            config.log_max_files,
            redactor.clone(),
        );
        let previous_restart = load_restart_count(&roots.state_root)?;
        let metrics_state = MetricsState {
            restart_count: previous_restart.saturating_add(1),
            ..MetricsState::default()
        };
        let inner = Arc::new(DaemonInner {
            roots,
            factory,
            clock,
            config,
            instance_id,
            started_at_unix,
            events,
            backend,
            redactor,
            approvals,
            runs: Mutex::new(BTreeMap::new()),
            run_aliases: Mutex::new(BTreeMap::new()),
            run_counter: AtomicU64::new(1),
            connections: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            subscriptions: AtomicUsize::new(0),
            subscriptions_changed: (Mutex::new(()), Condvar::new()),
            inflight_mutations: Mutex::new(BTreeSet::new()),
            inflight_cond: Condvar::new(),
            input_times: Mutex::new(VecDeque::new()),
            shutdown: AtomicBool::new(false),
            health_refresh_lock: Mutex::new(()),
            health_refresh_cond: Condvar::new(),
            evidence_inventory: Mutex::new(EvidenceInventory::default()),
            evidence_scan_count: AtomicU64::new(0),
            evidence_scan_lock: Mutex::new(()),
            evidence_full_scan_attempt_ms: AtomicU64::new(0),
            recovery_summary: Mutex::new(Value::Null),
            pending_recovery: Mutex::new(BTreeMap::new()),
            recovery_gate: Mutex::new(()),
            metrics: Mutex::new(metrics_state),
            daemon_log,
            connections_total: AtomicU64::new(0),
            reconnects_total: AtomicU64::new(0),
            event_append_errors: AtomicU64::new(0),
        });
        let recovery = ops::recover_on_startup(&inner)?;
        ops::resolve_pending_mutations(&inner)?;
        stage_core::error::best_effort(
            ops::refresh_pending_recovery(&inner, None),
            "daemon.startup_refresh_pending_recovery",
        );
        let restart_needed = tail_marker.is_some()
            || !recovery.recovered_staging.is_empty()
            || !recovery.recovered_operations.is_empty()
            || !recovery.viewer_recovery.is_empty()
            || !recovery.skipped.is_empty()
            || !recovery.errors.is_empty();
        let recovery_value = ops::json_value(&recovery)?;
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
                "viewer_recovery": recovery.viewer_recovery.len(),
                "recovery_errors": recovery.errors.len(),
            })),
        )?;
        inner.persist_metrics_state();
        ops::load_or_rescan_inventory(&inner);
        if let Err(error) = inner.refresh_health_snapshot() {
            let logged = inner.daemon_log.record(
                inner.now(),
                "warn",
                "daemon",
                "daemon.health_refresh_failed",
                None,
                None,
                Some(error.code.as_str()),
                &error.message,
            );
            if let Err(log_error) = logged {
                eprintln!(
                    "staged: daemon health refresh log write failed: {}",
                    log_error.message
                );
            }
        }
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
                    .with_data(ops::json_value(op)?),
                )?;
            }
            for viewer in &recovery.viewer_recovery {
                let ok = viewer.tainted.is_none();
                inner.emit_event(
                    EventV2::new(
                        started_at_unix,
                        0,
                        if ok {
                            "viewer.reattached"
                        } else {
                            "session.tainted"
                        },
                        EventCategoryV2Alias::Stage,
                        viewer.detail.clone(),
                    )
                    .with_ok(ok)
                    .with_stage(Some(viewer.stage.clone()))
                    .with_data(ops::json_value(viewer)?),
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
        let health_inner = self.inner.clone();
        let health_handle = match std::thread::Builder::new()
            .name(String::from("staged-health"))
            .spawn(move || health_refresh_loop(health_inner))
        {
            Ok(handle) => handle,
            Err(error) => {
                self.inner.shutdown.store(true, Ordering::SeqCst);
                stage_core::error::best_effort(UnixStream::connect(&path), "daemon.shutdown_wake");
                if handle.join().is_err() {
                    eprintln!("staged: daemon accept thread panicked during failed start");
                }
                return Err(daemon_error(
                    ErrorCode::HostIoError,
                    format!("spawn daemon health refresh thread: {error}"),
                ));
            }
        };
        Ok(RunningDaemon {
            inner: self.inner,
            socket_path: path,
            join: Some(handle),
            health_join: Some(health_handle),
            _singleton_lock: self.singleton_lock.take(),
        })
    }
}

pub const HEALTH_REFRESH_MS_RANGE: std::ops::RangeInclusive<u64> = 1..=60_000;
pub const EVIDENCE_RESCAN_MS_MAX: u64 = 3_600_000;

fn validate_health_intervals(config: &DaemonConfig) -> Result<(), StageError> {
    if !HEALTH_REFRESH_MS_RANGE.contains(&config.health_refresh_ms) {
        return Err(daemon_error(
            ErrorCode::ConfigUsageInvalid,
            format!(
                "health_refresh_ms {} is outside {}..={}",
                config.health_refresh_ms,
                HEALTH_REFRESH_MS_RANGE.start(),
                HEALTH_REFRESH_MS_RANGE.end()
            ),
        ));
    }
    if config.evidence_rescan_ms < config.health_refresh_ms
        || config.evidence_rescan_ms > EVIDENCE_RESCAN_MS_MAX
    {
        return Err(daemon_error(
            ErrorCode::ConfigUsageInvalid,
            format!(
                "evidence_rescan_ms {} must be within {}..={}",
                config.evidence_rescan_ms, config.health_refresh_ms, EVIDENCE_RESCAN_MS_MAX
            ),
        ));
    }
    Ok(())
}

fn health_refresh_loop(inner: Arc<DaemonInner>) {
    loop {
        let guard = inner
            .health_refresh_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let cadence = std::time::Duration::from_millis(inner.config.health_refresh_ms);
        let (guard, _) = inner
            .health_refresh_cond
            .wait_timeout(guard, cadence)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.shutdown.load(Ordering::SeqCst) {
            break;
        }
        drop(guard);
        let refresh = ops::health_cadence_tick(&inner);
        if let Err(error) = refresh {
            if let Err(log_error) = inner.daemon_log.record(
                inner.now(),
                "warn",
                "daemon",
                "daemon.health_refresh_failed",
                None,
                None,
                Some(error.code.as_str()),
                &error.message,
            ) {
                eprintln!(
                    "staged: daemon health refresh log write failed: {}",
                    log_error.message
                );
            }
        }
    }
}

fn bind_private_socket(
    path: &Path,
) -> Result<(UnixListener, stage_platform::unix::SocketIdentity), StageError> {
    stage_platform::paths::validate_socket_path(path)?;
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
                stage_platform::store::verify_private_dir(parent)?;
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
    stage_platform::store::verify_private_dir(parent)?;
    let listener = UnixListener::bind(path).map_err(|error| {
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
                inner.connections_total.fetch_add(1, Ordering::SeqCst);
                if inner.connections_total.load(Ordering::SeqCst) > 1 {
                    inner.reconnects_total.fetch_add(1, Ordering::SeqCst);
                }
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
                    let response = inner.finalize_response(request.id.clone(), envelope, false);
                    stage_core::error::best_effort(
                        write_json_line(&inner, &mut stream, response.as_value()),
                        "daemon.error_reply",
                    );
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
            Err(_error) => {
                if inner.shutdown.load(Ordering::SeqCst) {
                    break;
                }
            }
        }
    }
    if stage_platform::unix::socket_identity(&socket_path)
        .ok()
        .flatten()
        == Some(identity)
    {
        if let Err(error) = stage_platform::store::remove_file_if_exists(&socket_path) {
            eprintln!("staged: best-effort daemon.cleanup_socket failed: {error:?}");
        }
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
        let buffer = stage_core::io_retry::fill_buf(reader)?;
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

fn write_json_line(
    inner: &DaemonInner,
    stream: &mut UnixStream,
    value: &Value,
) -> std::io::Result<()> {
    let stall_ms = inner.config.limits.subscriber_write_stall_ms;
    match ops::write_frame_stalled(stream, value, Duration::from_millis(stall_ms)) {
        Ok(()) => Ok(()),
        Err(ops::FrameWriteFailure::Stalled) => {
            ops::record_frame_stall(
                inner,
                stall_ms,
                "daemon.response_write_stalled",
                "rpc.response",
            );
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "response frame write stalled",
            ))
        }
        Err(ops::FrameWriteFailure::Io(error)) => Err(error),
    }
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
            let response = inner.finalize_response(None, envelope, false);
            stage_core::error::best_effort(
                write_json_line(&inner, &mut stream, response.as_value()),
                "daemon.error_reply",
            );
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
        let response = inner.finalize_response(None, envelope, false);
        stage_core::error::best_effort(
            write_json_line(&inner, &mut stream, response.as_value()),
            "daemon.error_reply",
        );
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
                let response = inner.finalize_response(request.id.clone(), envelope, false);
                stage_core::error::best_effort(
                    write_json_line(&inner, &mut writer, response.as_value()),
                    "daemon.error_reply",
                );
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
                let response = inner.finalize_response(None, envelope, false);
                stage_core::error::best_effort(
                    write_json_line(&inner, &mut writer, response.as_value()),
                    "daemon.error_reply",
                );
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
                let envelope = inner.failure_envelope(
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
                let response = inner.finalize_response(request_id, envelope, false);
                stage_core::error::best_effort(
                    write_json_line(&inner, &mut writer, response.as_value()),
                    "daemon.error_reply",
                );
                break;
            }
            match api::parse_hello(&value) {
                Ok(hello) => {
                    if hello.protocol_version != PROTOCOL_VERSION {
                        let error =
                            api::protocol_error(&[PROTOCOL_VERSION], hello.protocol_version);
                        let request = blank_request("hello");
                        let envelope = inner.failure_envelope(
                            "hello",
                            &request,
                            None,
                            vec![error],
                            None,
                            None,
                            None,
                        );
                        let response = inner.finalize_response(request_id, envelope, false);
                        stage_core::error::best_effort(
                            write_json_line(&inner, &mut writer, response.as_value()),
                            "daemon.error_reply",
                        );
                        break;
                    }
                    let response = inner.hello_response(request_id);
                    if write_json_line(&inner, &mut writer, response.as_value()).is_err() {
                        break;
                    }
                    authenticated = true;
                }
                Err(error) => {
                    let request = blank_request("hello");
                    let envelope = inner.failure_envelope(
                        "hello",
                        &request,
                        None,
                        vec![error],
                        None,
                        None,
                        None,
                    );
                    let response = inner.finalize_response(request_id, envelope, false);
                    stage_core::error::best_effort(
                        write_json_line(&inner, &mut writer, response.as_value()),
                        "daemon.error_reply",
                    );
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
                let envelope = inner.failure_envelope(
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
                let response = inner.finalize_response(request_id, envelope, false);
                stage_core::error::best_effort(
                    write_json_line(&inner, &mut writer, response.as_value()),
                    "daemon.error_reply",
                );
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
                let response = inner.finalize_response(request.id.clone(), envelope, false);
                stage_core::error::best_effort(
                    write_json_line(&inner, &mut writer, response.as_value()),
                    "daemon.error_reply",
                );
                break;
            }
        }
        if request.op == "hello" {
            let response = inner.hello_response(request.id.clone());
            if write_json_line(&inner, &mut writer, response.as_value()).is_err() {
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
            let envelope =
                inner.failure_envelope(&request.op, &request, None, vec![error], None, None, None);
            let response = inner.finalize_response(request.id.clone(), envelope, false);
            if write_json_line(&inner, &mut writer, response.as_value()).is_err() {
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
        if write_json_line(&inner, &mut writer, response.as_value()).is_err() {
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
    /// Blocks until no subscription is active. Wakes on every subscription release; callers
    /// bound the wait externally (test watchdog) rather than polling.
    pub fn wait_subscriptions_idle(&self) {
        let (lock, cond) = &self.subscriptions_changed;
        let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        while self.subscriptions.load(Ordering::SeqCst) != 0 {
            guard = cond
                .wait(guard)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
    }

    pub fn now(&self) -> u64 {
        self.clock.now_unix()
    }

    pub fn engine_for(&self, mode: ModeId) -> Result<Engine, StageError> {
        let bundle = (self.factory)(mode)?;
        Ok(Engine::new(self.roots.clone(), bundle)
            .with_viewer_reattach_grace_ms(self.config.viewer_reattach_grace_ms)
            .with_redactor(self.redactor.clone()))
    }

    pub fn finalize_response(
        &self,
        request_id: Option<String>,
        mut envelope: ErrorEnvelope,
        replayed: bool,
    ) -> DaemonResponse {
        stamp_envelope_backend(&self.backend, &mut envelope);
        envelope.protocol_version = Some(PROTOCOL_VERSION);
        envelope.id = request_id;
        if replayed {
            envelope.replayed = Some(true);
            for error in &mut envelope.errors {
                let mut details = error.details.as_object().cloned().unwrap_or_default();
                details.insert(String::from("status"), json!("failed"));
                details.insert(String::from("recoverable"), json!(false));
                error.details = Value::Object(details);
            }
        }
        let value = api::envelope_json(&envelope);
        DaemonResponse(stage_core::redact::redact_envelope_value(
            &self.redactor,
            value,
        ))
    }

    pub fn hello_response(&self, request_id: Option<String>) -> DaemonResponse {
        let failure_id = request_id.clone();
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
        let payload_value = match ops::json_value(&payload) {
            Ok(value) => value,
            Err(error) => return self.hello_failure(failure_id.clone(), error),
        };
        let envelope = ErrorEnvelope::success(
            RunContext::new("", "hello"),
            payload_value.clone(),
            CleanupReport::not_required(),
        );
        let mut response = self.finalize_response(request_id, envelope, false);
        if let Some(object) = response.value_mut().as_object_mut() {
            if let Some(payload_obj) = payload_value.as_object() {
                for (key, item) in payload_obj {
                    if key != "protocol_version" {
                        object.insert(key.clone(), item.clone());
                    }
                }
            }
            if let Err(error) = stamp_backend_map(&self.backend, object) {
                return self.hello_failure(failure_id, error);
            }
            object.insert(String::from("protocol_version"), json!(PROTOCOL_VERSION));
        }
        response
    }

    fn hello_failure(&self, request_id: Option<String>, error: StageError) -> DaemonResponse {
        let request = blank_request("hello");
        let envelope =
            self.failure_envelope("hello", &request, None, vec![error], None, None, None);
        self.finalize_response(request_id, envelope, false)
    }

    pub fn emit_event(&self, mut event: EventV2) -> Result<EventV2, StageError> {
        let now = self.now();
        event.backend = Some(self.backend.clone());
        let mut data_object = match std::mem::take(&mut event.data) {
            Value::Object(object) => object,
            Value::Null => serde_json::Map::new(),
            other => {
                let mut object = serde_json::Map::new();
                object.insert(String::from("value"), other);
                object
            }
        };
        stamp_backend_map(&self.backend, &mut data_object)?;
        event.data = Value::Object(data_object);
        let recorded = match self.events.append(event, now) {
            Ok(recorded) => recorded,
            Err(error) => {
                self.event_append_errors.fetch_add(1, Ordering::SeqCst);
                let line = self.daemon_log.record(
                    now,
                    "error",
                    "events",
                    "daemon.event_append_failed",
                    None,
                    None,
                    Some(error.code.as_str()),
                    &error.message,
                );
                if let Err(log_error) = line {
                    eprintln!("staged: daemon log write failed: {}", log_error.message);
                }
                return Err(event_log_error(error));
            }
        };
        let level = if recorded.severity == "warning" {
            "warn"
        } else if recorded.ok {
            "info"
        } else {
            "error"
        };
        let logged = self.daemon_log.record(
            now,
            level,
            recorded.category.as_str(),
            &recorded.event_type,
            recorded.run_id.as_deref(),
            recorded.correlation_id.as_deref(),
            recorded.code.map(|code| code.as_str()),
            &recorded.message,
        );
        if let Err(log_error) = logged {
            eprintln!("staged: daemon log write failed: {}", log_error.message);
        }
        Ok(recorded)
    }

    pub fn record_run_metrics(
        &self,
        mode: &str,
        result: &str,
        duration_ms: u64,
        tests: &[(&str, &str)],
        cleanup_failed: bool,
        capture_failed: bool,
    ) {
        {
            let mut metrics = self
                .metrics
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            metrics.record_run(mode, result, duration_ms, tests);
            if cleanup_failed {
                metrics.record_cleanup_failure();
            }
            if capture_failed {
                metrics.record_capture_failure();
            }
        }
        self.persist_metrics_state();
    }

    pub fn persist_metrics_state(&self) {
        let result = self.metrics_snapshot().and_then(|snapshot| {
            let mut text = serde_json::to_string_pretty(&snapshot).map_err(|error| {
                daemon_error(
                    ErrorCode::HarnessInternalError,
                    format!("metrics json: {error}"),
                )
            })?;
            text.push('\n');
            stage_platform::store::write_derived_view(
                &self.roots.state_root.join("metrics-state.json"),
                text.as_bytes(),
                0o600,
            )
        });
        durable::handle_derived_view_failure("daemon.metrics_persist", result);
    }

    pub fn metrics_snapshot(&self) -> Result<Value, StageError> {
        let state = self
            .metrics
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let active_runs = self
            .runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .filter(|handle| !handle.is_finished())
            .count() as u64;
        let inventory = ops::inventory_snapshot(self);
        if let Some(error) = &inventory.error {
            return Err(daemon_error(
                ErrorCode::HarnessEvidenceIntegrityFailed,
                format!("evidence inventory scan failed: {error}"),
            ));
        }
        let top_level =
            stage_platform::evidence_ops::evidence_top_level_problems(&self.roots.evidence_root);
        // Invalid metadata and unreadable entries are different failures; each entry names its
        // own operation and path.
        let problem = inventory
            .invalid
            .first()
            .map(|first| format!("evidence bundle metadata is invalid: {first}"))
            .or_else(|| {
                inventory
                    .unreadable
                    .first()
                    .or(top_level.first())
                    .map(|first| format!("evidence tree is not readable: {first}"))
            });
        if let Some(message) = problem {
            return Err(daemon_error(
                ErrorCode::HarnessEvidenceIntegrityFailed,
                message,
            ));
        }
        let evidence_runs = inventory.bundles as u64;
        let evidence_bytes = inventory.bytes;
        let disk_free_bytes = stage_platform::disk::free_bytes(&self.roots.evidence_root)
            .or_else(|| stage_platform::disk::free_bytes(&self.roots.state_root));
        let mut snapshot = state.to_snapshot(&MetricsGauges {
            active_runs,
            last_event_seq: self.events.last_seq(),
            evidence_runs,
            evidence_bytes,
            disk_free_bytes,
            connections_total: self.connections_total.load(Ordering::SeqCst),
            connections_active: self.connections.load(Ordering::SeqCst) as u64,
            subscriptions_active: self.subscriptions.load(Ordering::SeqCst) as u64,
            reconnects_total: self.reconnects_total.load(Ordering::SeqCst),
            event_append_errors_total: self.event_append_errors.load(Ordering::SeqCst),
        });
        if let Some(object) = snapshot.as_object_mut() {
            object.insert(String::from("started_at_unix"), json!(self.started_at_unix));
            object.insert(
                String::from("started_at"),
                json!(stage_core::evidence_v2::format_timestamp(
                    self.started_at_unix
                )),
            );
            object.insert(
                String::from("uptime_s"),
                json!(self.now().saturating_sub(self.started_at_unix)),
            );
        }
        Ok(snapshot)
    }

    pub fn persist_health_snapshot(&self, snapshot: &Value) -> Result<(), StageError> {
        let path = self.roots.state_root.join("health.json");
        let mut text = serde_json::to_string_pretty(snapshot).map_err(|error| {
            daemon_error(
                ErrorCode::HarnessInternalError,
                format!("health json: {error}"),
            )
        })?;
        text.push('\n');
        stage_platform::store::write_derived_view(&path, text.as_bytes(), 0o600)
    }

    pub fn refresh_health_snapshot(self: &Arc<Self>) -> Result<Value, StageError> {
        ops::refresh_health_snapshot(self)
    }

    pub fn refresh_health_snapshot_deep(self: &Arc<Self>, deep: bool) -> Result<Value, StageError> {
        ops::refresh_health_snapshot_with_rescan(self, true, deep)
    }

    pub fn rescan_evidence_inventory(&self, deep: bool) -> Result<EvidenceInventory, StageError> {
        ops::rescan_evidence_inventory(self, deep)
    }

    /// A mutation whose effect on the inventory is not tracked as a delta (prune, doctor
    /// fixes, failed operations): the next cadence performs the serialized rescan.
    pub fn note_evidence_mutated(&self) {
        ops::inventory_mark_dirty(self);
    }

    /// A bundle `runs/<mode>/<run_id>` was published: apply its own audit as a delta.
    pub fn note_bundle_published(&self, mode: ModeId, run_id: &str) {
        ops::inventory_note_bundle(
            self,
            &self
                .roots
                .evidence_root
                .join("runs")
                .join(mode.as_str())
                .join(run_id),
        );
    }

    /// Apply the delta for a bundle directory published at `bundle_dir`.
    pub fn note_bundle_dir(&self, bundle_dir: &Path) {
        ops::inventory_note_bundle(self, bundle_dir);
    }

    /// Byte length of `path` for a later [`Self::note_file_changed`]; `None` is unknown.
    pub fn evidence_file_len(path: &Path) -> Option<u64> {
        ops::inventory_observed_len(path)
    }

    /// A single evidence file changed from `before` bytes (see [`Self::evidence_file_len`]).
    pub fn note_file_changed(&self, path: &Path, before: Option<u64>) {
        ops::inventory_note_file(self, path, before);
    }

    /// Rescan and log a failure. The failure is also recorded on the inventory, which makes
    /// the next health snapshot unhealthy; it is never dropped silently.
    pub fn rescan_evidence_inventory_logged(&self, deep: bool) {
        if let Err(error) = ops::rescan_evidence_inventory(self, deep) {
            if let Err(log_error) = self.daemon_log.record(
                self.now(),
                "warn",
                "daemon",
                "daemon.evidence_inventory_failed",
                None,
                None,
                Some(error.code.as_str()),
                &error.message,
            ) {
                eprintln!(
                    "staged: daemon evidence inventory log write failed: {}",
                    log_error.message
                );
            }
        }
    }

    /// One health cadence step (also run by the background loop): refresh when due.
    pub fn health_cadence_tick(self: &Arc<Self>) -> Result<(), StageError> {
        ops::health_cadence_tick(self)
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

    #[expect(
        clippy::too_many_arguments,
        reason = "failure envelope mirrors request context, errors, cleanup, partial state and result"
    )]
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
            error.message.clone(),
        );
        wrapped.details = error.details.clone();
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

pub struct RunMetaInput<'a> {
    pub run_id: &'a str,
    pub operation: &'a str,
    pub stage: &'a str,
    pub mode: Option<ModeId>,
    pub modes: Vec<ModeId>,
    pub owner: &'a str,
    pub started_at_unix: u64,
    pub timeout_ms: Option<u64>,
    pub selection: Vec<String>,
}

pub fn run_meta_for(input: RunMetaInput<'_>) -> RunMeta {
    let RunMetaInput {
        run_id,
        operation,
        stage,
        mode,
        modes,
        owner,
        started_at_unix,
        timeout_ms,
        selection,
    } = input;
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
    }
}
