//! Durable v2 NDJSON event stream with monotonic cursors, replay, retention and bounded subscriptions.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::store;
use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::{BackendIdentity, EventCategoryV2};
use stage_core::redact::Redactor;

pub const EVENT_SCHEMA_VERSION: u32 = 2;
pub const EVENT_STATE_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_ACTIVE_BYTES: u64 = 50 * 1024 * 1024;
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 100 * 1024 * 1024;
pub const DEFAULT_MAX_ARCHIVES: usize = 5;
pub const DEFAULT_ARCHIVE_RETENTION_SECS: u64 = 90 * 24 * 60 * 60;
const SPARSE_OFFSET_STRIDE: u64 = 32;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventV2 {
    pub schema_version: u32,
    pub seq: u64,
    pub ts_unix: u64,
    pub event_id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub category: EventCategoryV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub ok: bool,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<ErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_class: Option<stage_core::error::ErrorClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub data: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendIdentity>,
}

impl EventV2 {
    pub fn new(
        ts_unix: u64,
        seq: u64,
        event_type: impl Into<String>,
        category: EventCategoryV2,
        message: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: EVENT_SCHEMA_VERSION,
            seq,
            ts_unix,
            event_id: format!("evt-{seq}"),
            event_type: event_type.into(),
            category,
            stage: None,
            mode: None,
            run_id: None,
            run_seq: None,
            test: None,
            action: None,
            actor: None,
            ok: true,
            severity: String::from("info"),
            code: None,
            error_class: None,
            correlation_id: None,
            request_id: None,
            message: message.into(),
            duration_ms: None,
            data: Value::Null,
            detail: None,
            backend: None,
        }
    }

    pub fn with_stage(mut self, stage: Option<String>) -> Self {
        self.stage = stage;
        self
    }

    pub fn with_mode(mut self, mode: Option<String>) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_run(mut self, run_id: Option<String>, run_seq: Option<u64>) -> Self {
        self.run_id = run_id;
        self.run_seq = run_seq;
        self
    }

    pub fn with_test(mut self, test: Option<String>) -> Self {
        self.test = test;
        self
    }

    pub fn with_action(mut self, action: Option<String>) -> Self {
        self.action = action;
        self
    }

    pub fn with_actor(mut self, actor: Option<String>) -> Self {
        self.actor = actor;
        self
    }

    pub fn with_ok(mut self, ok: bool) -> Self {
        self.ok = ok;
        self
    }

    pub fn with_severity(mut self, severity: impl Into<String>) -> Self {
        self.severity = severity.into();
        self
    }

    pub fn with_error(mut self, error: &StageError) -> Self {
        self.ok = false;
        self.severity = String::from("error");
        self.code = Some(error.code);
        self.error_class = Some(error.class);
        self
    }

    pub fn with_correlation(
        mut self,
        correlation_id: Option<String>,
        request_id: Option<String>,
    ) -> Self {
        self.correlation_id = correlation_id;
        self.request_id = request_id;
        self
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = data;
        self
    }

    pub fn with_duration_ms(mut self, duration_ms: u64) -> Self {
        self.duration_ms = Some(duration_ms);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventLogConfig {
    pub max_active_bytes: u64,
    pub max_archives: usize,
    pub archive_retention_secs: u64,
    pub subscriber_queue_frames: usize,
}

impl Default for EventLogConfig {
    fn default() -> Self {
        Self {
            max_active_bytes: DEFAULT_MAX_ACTIVE_BYTES,
            max_archives: DEFAULT_MAX_ARCHIVES,
            archive_retention_secs: DEFAULT_ARCHIVE_RETENTION_SECS,
            subscriber_queue_frames: stage_core::api::DEFAULT_SUBSCRIBER_QUEUE_FRAMES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EventFilter {
    #[serde(default)]
    pub category: Option<EventCategoryV2>,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
}

impl EventFilter {
    pub fn matches(&self, event: &EventV2) -> bool {
        if let Some(category) = self.category {
            if event.category != category {
                return false;
            }
        }
        if let Some(stage) = &self.stage {
            if event.stage.as_deref() != Some(stage.as_str()) {
                return false;
            }
        }
        if let Some(run_id) = &self.run_id {
            if event.run_id.as_deref() != Some(run_id.as_str()) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventPage {
    pub events: Vec<EventV2>,
    pub next_seq: u64,
    pub has_more: bool,
    pub retained_from_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SegmentMeta {
    pub name: String,
    pub first_seq: u64,
    pub last_seq: u64,
    pub last_ts: u64,
    pub size: u64,
    #[serde(default)]
    pub offsets: Vec<(u64, u64)>,
}

impl SegmentMeta {
    fn empty(name: impl Into<String>, next_seq: u64) -> Self {
        Self {
            name: name.into(),
            first_seq: next_seq,
            last_seq: 0,
            last_ts: 0,
            size: 0,
            offsets: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.size == 0 || self.last_seq < self.first_seq
    }

    fn range_end(&self) -> u64 {
        if self.is_empty() {
            self.first_seq.saturating_sub(1)
        } else {
            self.last_seq
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct EventState {
    schema_version: u32,
    next_seq: u64,
    retained_from_seq: u64,
    #[serde(default)]
    archives: Vec<SegmentMeta>,
}

type ArchivePathEntry = (String, PathBuf, u64, u64, u64);

#[derive(Clone)]
struct LoadedLog {
    next_seq: u64,
    retained_from_seq: u64,
    archives: Vec<SegmentMeta>,
    active: SegmentMeta,
}

struct SubscriberQueue {
    events: VecDeque<EventV2>,
    overflowed: bool,
    closed: bool,
}

struct SubscriberSlot {
    id: u64,
    filter: EventFilter,
    queue: Arc<(Mutex<SubscriberQueue>, Condvar)>,
}

struct EventLogInner {
    subscribers: Mutex<Vec<SubscriberSlot>>,
    next_subscriber_id: AtomicU64,
    last_prune_unix: AtomicU64,
}

#[derive(Default)]
struct LogCache {
    loaded: Option<LoadedLog>,
}

#[derive(Clone)]
pub struct EventLog {
    root: PathBuf,
    config: EventLogConfig,
    inner: Arc<EventLogInner>,
    cache: Arc<Mutex<LogCache>>,
    operation: Arc<Mutex<()>>,
    redactor: Redactor,
}

fn probe_open(path: &Path) -> std::io::Result<File> {
    crate::test_io::record_open();
    File::open(path)
}

fn probe_metadata(path: &Path) -> std::io::Result<fs::Metadata> {
    crate::test_io::record_stat();
    fs::metadata(path)
}

fn probe_read_dir(path: &Path) -> std::io::Result<fs::ReadDir> {
    crate::test_io::record_read_dir();
    fs::read_dir(path)
}

fn probe_read_to_string(path: &Path) -> std::io::Result<String> {
    crate::test_io::record_open();
    crate::test_io::record_read();
    fs::read_to_string(path)
}

fn probe_read_line(reader: &mut BufReader<File>, line: &mut String) -> std::io::Result<usize> {
    let read = reader.read_line(line)?;
    if read > 0 {
        crate::test_io::record_read();
    }
    Ok(read)
}

fn probe_read_exact(file: &mut File, buffer: &mut [u8]) -> std::io::Result<()> {
    file.read_exact(buffer)?;
    crate::test_io::record_read();
    Ok(())
}

fn event_log_error(context: &str, message: impl Into<String>) -> StageError {
    StageError::new(
        ErrorCode::DaemonEventLogUnavailable,
        Phase::Report,
        format!("{context}: {}", message.into()),
    )
}

fn map_store_error(context: &str, error: StageError) -> StageError {
    event_log_error(context, error.message.clone())
}

pub struct Subscription {
    log: EventLog,
    id: u64,
    queue: Arc<(Mutex<SubscriberQueue>, Condvar)>,
    filter: EventFilter,
    last_seq: u64,
    retained_from_seq: u64,
}

pub enum SubscriptionNext {
    Event(Box<EventV2>),
    Overflow(StageError),
    Closed,
    Timeout,
}

impl Subscription {
    pub fn ack_value(&self) -> Value {
        json!({
            "type": "ack",
            "next_seq": self.last_seq,
            "retained_from_seq": self.retained_from_seq,
        })
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    pub fn mark_sent(&mut self, seq: u64) {
        if seq > self.last_seq {
            self.last_seq = seq;
        }
    }

    pub fn retained_from_seq(&self) -> u64 {
        self.retained_from_seq
    }

    /// Return the cursor-expired error if the bounded queue is already known to have overflowed.
    pub fn overflow_error(&self) -> Option<StageError> {
        let (lock, _) = &*self.queue;
        let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.overflowed {
            Some(
                self.log
                    .cursor_expired_error(self.last_seq, self.retained_from_seq),
            )
        } else {
            None
        }
    }

    pub fn next(&mut self, timeout: Duration) -> SubscriptionNext {
        let deadline = Instant::now() + timeout;
        let (lock, condition) = &*self.queue;
        let mut guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        loop {
            if guard.overflowed {
                let error = self
                    .log
                    .cursor_expired_error(self.last_seq, self.retained_from_seq);
                return SubscriptionNext::Overflow(error);
            }
            if guard.closed {
                return SubscriptionNext::Closed;
            }
            if let Some(event) = guard.events.pop_front() {
                if event.seq <= self.last_seq || !self.filter.matches(&event) {
                    continue;
                }
                self.last_seq = event.seq;
                return SubscriptionNext::Event(Box::new(event));
            }
            let now = Instant::now();
            if now >= deadline {
                return SubscriptionNext::Timeout;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next_guard, wait) = condition
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard = next_guard;
            if wait.timed_out() {
                return SubscriptionNext::Timeout;
            }
        }
    }

    pub fn close(&mut self) {
        self.log.unsubscribe(self.id);
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.log.unsubscribe(self.id);
    }
}

fn validate_event_value(value: &Value) -> Result<(), StageError> {
    let Some(object) = value.as_object() else {
        return Err(event_log_error(
            "parse event line",
            "event must be a JSON object",
        ));
    };
    const FIELDS: &[&str] = &[
        "schema_version",
        "seq",
        "ts_unix",
        "event_id",
        "type",
        "category",
        "stage",
        "mode",
        "run_id",
        "run_seq",
        "test",
        "action",
        "actor",
        "ok",
        "severity",
        "code",
        "error_class",
        "correlation_id",
        "request_id",
        "message",
        "duration_ms",
        "data",
        "detail",
        "backend",
    ];
    for key in object.keys() {
        if !FIELDS.contains(&key.as_str()) {
            return Err(event_log_error(
                "parse event line",
                format!("unknown event field '{key}'"),
            ));
        }
    }
    if object.get("schema_version").and_then(Value::as_u64) != Some(EVENT_SCHEMA_VERSION as u64) {
        return Err(event_log_error(
            "parse event line",
            "missing or unsupported event schema_version",
        ));
    }
    let seq = object
        .get("seq")
        .and_then(Value::as_u64)
        .filter(|seq| *seq > 0);
    if seq.is_none() {
        return Err(event_log_error(
            "parse event line",
            "seq must be a positive integer",
        ));
    }
    if object.get("ts_unix").and_then(Value::as_u64).is_none() {
        return Err(event_log_error(
            "parse event line",
            "ts_unix must be an integer",
        ));
    }
    for key in ["event_id", "type", "severity", "message"] {
        match object.get(key).and_then(Value::as_str) {
            Some(text) if !text.is_empty() => {}
            _ => {
                return Err(event_log_error(
                    "parse event line",
                    format!("{key} must be a non-empty string"),
                ))
            }
        }
    }
    let Some(category) = object.get("category").and_then(Value::as_str) else {
        return Err(event_log_error(
            "parse event line",
            "category must be a string",
        ));
    };
    if EventCategoryV2::from_name(category).is_none() {
        return Err(event_log_error(
            "parse event line",
            format!("unknown event category '{category}'"),
        ));
    }
    if !object.get("ok").map(Value::is_boolean).unwrap_or(false) {
        return Err(event_log_error("parse event line", "ok must be a boolean"));
    }
    if !object.contains_key("data") {
        return Err(event_log_error(
            "parse event line",
            "data field is required",
        ));
    }
    for key in [
        "stage",
        "mode",
        "run_id",
        "test",
        "action",
        "actor",
        "correlation_id",
        "request_id",
    ] {
        if let Some(value) = object.get(key) {
            if !value.is_string() && !value.is_null() {
                return Err(event_log_error(
                    "parse event line",
                    format!("{key} must be a string"),
                ));
            }
        }
    }
    if let Some(value) = object.get("run_seq") {
        if !value.is_u64() && !value.is_null() {
            return Err(event_log_error(
                "parse event line",
                "run_seq must be an integer",
            ));
        }
    }
    if let Some(value) = object.get("duration_ms") {
        if !value.is_u64() && !value.is_null() {
            return Err(event_log_error(
                "parse event line",
                "duration_ms must be an integer",
            ));
        }
    }
    if let Some(code) = object.get("code") {
        if !code.is_null() && !code.is_string() {
            return Err(event_log_error("parse event line", "code must be a string"));
        }
    }
    if let Some(backend) = object.get("backend") {
        if !backend.is_object() && !backend.is_null() {
            return Err(event_log_error(
                "parse event line",
                "backend must be an object",
            ));
        }
    }
    Ok(())
}

fn scrub_event(redactor: &stage_core::redact::Redactor, event: &mut EventV2) {
    event.event_id = redactor.scrub_str(&event.event_id);
    event.event_type = redactor.scrub_str(&event.event_type);
    if let Some(stage) = &event.stage {
        event.stage = Some(redactor.scrub_str(stage));
    }
    if let Some(mode) = &event.mode {
        event.mode = Some(redactor.scrub_str(mode));
    }
    if let Some(run_id) = &event.run_id {
        event.run_id = Some(redactor.scrub_str(run_id));
    }
    if let Some(test) = &event.test {
        event.test = Some(redactor.scrub_str(test));
    }
    if let Some(action) = &event.action {
        event.action = Some(redactor.scrub_str(action));
    }
    if let Some(actor) = &event.actor {
        event.actor = Some(redactor.scrub_str(actor));
    }
    event.severity = redactor.scrub_str(&event.severity);
    if let Some(correlation) = &event.correlation_id {
        event.correlation_id = Some(redactor.scrub_str(correlation));
    }
    if let Some(request) = &event.request_id {
        event.request_id = Some(redactor.scrub_str(request));
    }
    event.message = redactor.scrub_str(&event.message);
    event.data = redactor.scrub_value(&event.data);
    if let Some(detail) = &event.detail {
        event.detail = Some(redactor.scrub_value(detail));
    }
    if let Some(backend) = &mut event.backend {
        backend.kind = redactor.scrub_str(&backend.kind);
        if let Some(version) = &backend.version {
            backend.version = Some(redactor.scrub_str(version));
        }
    }
}

/// Parse and validate one stored line. Reads never run the redactor: events are scrubbed once
/// before append, and served content is scrubbed at the response or subscription boundary,
/// outside the log's `operation` lock (re-scrubbing here serialised multi-MB scrubs behind
/// that lock and starved heartbeats and other subscribers).
fn parse_event_line(line: &str) -> Result<EventV2, StageError> {
    let value: Value = serde_json::from_str(line)
        .map_err(|error| event_log_error("parse event line", error.to_string()))?;
    validate_event_value(&value)?;
    serde_json::from_value(value)
        .map_err(|error| event_log_error("parse event line shape", error.to_string()))
}

impl EventLog {
    pub fn new(root: impl Into<PathBuf>, redactor: Redactor) -> Self {
        Self::with_config(root, EventLogConfig::default(), redactor)
    }

    pub fn with_config(
        root: impl Into<PathBuf>,
        config: EventLogConfig,
        redactor: Redactor,
    ) -> Self {
        Self {
            root: root.into(),
            config,
            inner: Arc::new(EventLogInner {
                subscribers: Mutex::new(Vec::new()),
                next_subscriber_id: AtomicU64::new(1),
                last_prune_unix: AtomicU64::new(0),
            }),
            cache: Arc::new(Mutex::new(LogCache::default())),
            operation: Arc::new(Mutex::new(())),
            redactor,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn active_path(&self) -> PathBuf {
        self.root.join("events.jsonl")
    }

    pub fn last_seq(&self) -> u64 {
        let mut cache = self.cache();
        if cache.loaded.is_none() {
            if let Ok(loaded) = self.load_from_disk() {
                cache.loaded = Some(loaded);
            }
        }
        cache
            .loaded
            .as_ref()
            .map(|loaded| loaded.next_seq.saturating_sub(1))
            .unwrap_or(0)
    }

    pub fn validate_all(&self) -> Result<(), StageError> {
        let _operation = self
            .operation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let loaded = self.load_from_disk()?;
        let mut cache = self.cache();
        cache.loaded = Some(loaded);
        Ok(())
    }

    fn state_path(&self) -> PathBuf {
        self.root.join("events-state.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join("events.lock")
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, LogCache> {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn list_archive_paths(&self) -> Result<Vec<ArchivePathEntry>, StageError> {
        let entries = match probe_read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(event_log_error(
                    "read event archive directory",
                    format!("{}: {error}", self.root.display()),
                ))
            }
        };
        let mut archives = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                event_log_error(
                    "read event archive directory",
                    format!("{}: {error}", self.root.display()),
                )
            })?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(rest) = name
                .strip_prefix("events.")
                .and_then(|value| value.strip_suffix(".jsonl"))
            else {
                continue;
            };
            let Some((from, to)) = rest.split_once('-') else {
                continue;
            };
            let (Ok(from_seq), Ok(to_seq)) = (from.parse::<u64>(), to.parse::<u64>()) else {
                continue;
            };
            let path = entry.path();
            let size = probe_metadata(&path)
                .map_err(|error| {
                    event_log_error("stat event archive", format!("{}: {error}", path.display()))
                })?
                .len();
            archives.push((name, path, from_seq, to_seq, size));
        }
        archives.sort_by_key(|item| item.2);
        Ok(archives)
    }

    fn read_state_file(&self) -> Result<Option<EventState>, StageError> {
        let path = self.state_path();
        let text = match probe_read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(event_log_error(
                    "read event state",
                    format!("{}: {error}", path.display()),
                ))
            }
        };
        let state: EventState = serde_json::from_str(&text).map_err(|error| {
            event_log_error("parse event state", format!("{}: {error}", path.display()))
        })?;
        if state.schema_version != EVENT_STATE_SCHEMA_VERSION {
            return Err(event_log_error(
                "event state schema",
                format!(
                    "{}: unsupported schema {}",
                    path.display(),
                    state.schema_version
                ),
            ));
        }
        if state.next_seq == 0 {
            return Err(event_log_error(
                "event state",
                format!("{}: next_seq must be at least 1", path.display()),
            ));
        }
        Ok(Some(state))
    }

    fn write_state(&self, loaded: &LoadedLog) -> Result<(), StageError> {
        let state = EventState {
            schema_version: EVENT_STATE_SCHEMA_VERSION,
            next_seq: loaded.next_seq,
            retained_from_seq: loaded.retained_from_seq,
            archives: loaded.archives.clone(),
        };
        let mut text = serde_json::to_string_pretty(&state)
            .map_err(|error| event_log_error("serialize event state", error.to_string()))?;
        text.push('\n');
        store::write_atomic_private(&self.state_path(), text.as_bytes(), 0o600)
            .map_err(|error| map_store_error("write event state", error))
    }

    fn scan_segment_from_disk(
        &self,
        name: &str,
        path: &Path,
    ) -> Result<Option<SegmentMeta>, StageError> {
        let file = match probe_open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(event_log_error(
                    "open event segment",
                    format!("{}: {error}", path.display()),
                ))
            }
        };
        let mut reader = BufReader::new(file);
        let mut offsets = Vec::new();
        let mut offset = 0u64;
        let mut first_seq = 0u64;
        let mut last_seq = 0u64;
        let mut last_ts = 0u64;
        loop {
            let mut line = String::new();
            let read = probe_read_line(&mut reader, &mut line).map_err(|error| {
                event_log_error("read event segment", format!("{}: {error}", path.display()))
            })?;
            if read == 0 {
                break;
            }
            let line_start = offset;
            offset = offset.saturating_add(read as u64);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let event = parse_event_line(trimmed).map_err(|error| {
                let mut wrapped = event_log_error(
                    "validate event segment",
                    format!("{}: {}", path.display(), error.message),
                );
                wrapped.details = error.details.clone();
                wrapped
            })?;
            if first_seq == 0 {
                first_seq = event.seq;
                last_seq = event.seq;
                offsets.push((event.seq, line_start));
            } else {
                if event.seq <= last_seq {
                    return Err(event_log_error(
                        "validate event segment",
                        format!(
                            "{name}: seq {} is not strictly after {}",
                            event.seq, last_seq
                        ),
                    ));
                }
                if (event.seq - first_seq).is_multiple_of(SPARSE_OFFSET_STRIDE) {
                    offsets.push((event.seq, line_start));
                }
                last_seq = event.seq;
            }
            last_ts = event.ts_unix;
        }
        if first_seq == 0 {
            return Ok(None);
        }
        Ok(Some(SegmentMeta {
            name: name.to_owned(),
            first_seq,
            last_seq,
            last_ts,
            size: offset,
            offsets,
        }))
    }

    fn segment_meta_from_disk(
        &self,
        name: &str,
        path: &Path,
        expected_first: u64,
        expected_last: u64,
    ) -> Result<SegmentMeta, StageError> {
        let meta = self.scan_segment_from_disk(name, path)?.ok_or_else(|| {
            event_log_error("validate event segment", format!("archive {name} is empty"))
        })?;
        if meta.first_seq != expected_first || meta.last_seq != expected_last {
            return Err(event_log_error(
                "validate event segment",
                format!(
                    "archive {name} seq range {}-{} does not match filename {expected_first}-{expected_last}",
                    meta.first_seq, meta.last_seq
                ),
            ));
        }
        Ok(meta)
    }

    fn load_from_disk(&self) -> Result<LoadedLog, StageError> {
        let state = self.read_state_file()?;
        let mut archives = Vec::new();
        for (name, path, from_seq, to_seq, expected_size) in self.list_archive_paths()? {
            let meta = self.segment_meta_from_disk(&name, &path, from_seq, to_seq)?;
            if meta.size != expected_size {
                return Err(event_log_error(
                    "validate event segment",
                    format!(
                        "archive {} size {} does not match directory metadata {expected_size}",
                        path.display(),
                        meta.size
                    ),
                ));
            }
            archives.push(meta);
        }
        archives.sort_by_key(|meta| meta.first_seq);
        let active_path = self.active_path();
        let active_meta = self.scan_segment_from_disk("events.jsonl", &active_path)?;
        let mut archive_last = archives.iter().map(|meta| meta.last_seq).max().unwrap_or(0);
        let stored_next = state.as_ref().map(|state| state.next_seq).unwrap_or(1);
        let mut next_seq = stored_next.max(archive_last.saturating_add(1)).max(1);
        if let Some(meta) = &active_meta {
            next_seq = next_seq.max(meta.last_seq.saturating_add(1));
        }
        archive_last = archives.iter().map(|meta| meta.last_seq).max().unwrap_or(0);
        next_seq = next_seq.max(archive_last.saturating_add(1)).max(1);
        let active = active_meta.unwrap_or_else(|| SegmentMeta::empty("events.jsonl", next_seq));
        let retained_from_seq = archives
            .first()
            .map(|meta| meta.first_seq)
            .or_else(|| (!active.is_empty()).then_some(active.first_seq))
            .unwrap_or(next_seq);
        Ok(LoadedLog {
            next_seq,
            retained_from_seq,
            archives,
            active,
        })
    }

    fn cursor_expired_error_with(
        &self,
        next_seq: u64,
        since_seq: u64,
        retained_from_seq: u64,
    ) -> StageError {
        let mut error = StageError::new(
            ErrorCode::EventsCursorExpired,
            Phase::Preflight,
            format!(
                "event cursor {since_seq} expired; retained floor is {retained_from_seq}, resync with a fresh cursor"
            ),
        );
        error.details = json!({
            "since_seq": since_seq,
            "retained_from_seq": retained_from_seq,
            "next_seq": next_seq,
            "fresh_cursor": retained_from_seq.saturating_sub(1),
            "retry_after_ms": 0,
        });
        error
    }

    fn cursor_expired_error(&self, since_seq: u64, retained_from_seq: u64) -> StageError {
        let last_seq = self.last_seq();
        self.cursor_expired_error_with(last_seq.saturating_add(1), since_seq, retained_from_seq)
    }

    fn repair_torn_tail_locked(&self, ts_unix: u64) -> Result<Option<EventV2>, StageError> {
        let path = self.active_path();
        let mut file = match probe_open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(event_log_error("open active event log", error.to_string())),
        };
        let len = file
            .metadata()
            .map_err(|error| event_log_error("stat active event log", error.to_string()))?
            .len();
        if len == 0 {
            return Ok(None);
        }
        file.seek(SeekFrom::Start(len - 1))
            .map_err(|error| event_log_error("seek active tail", error.to_string()))?;
        let mut last = [0u8; 1];
        probe_read_exact(&mut file, &mut last)
            .map_err(|error| event_log_error("read active tail", error.to_string()))?;
        if last[0] == b'\n' {
            return Ok(None);
        }
        let mut boundary = 0u64;
        let mut scan_end = len;
        let mut chunk = vec![0u8; 64 * 1024];
        while scan_end > 0 {
            let start = scan_end.saturating_sub(chunk.len() as u64);
            let size = (scan_end - start) as usize;
            file.seek(SeekFrom::Start(start))
                .map_err(|error| event_log_error("seek event tail repair", error.to_string()))?;
            probe_read_exact(&mut file, &mut chunk[..size])
                .map_err(|error| event_log_error("read event tail repair", error.to_string()))?;
            if let Some(index) = chunk[..size].iter().rposition(|byte| *byte == b'\n') {
                boundary = start + index as u64 + 1;
                break;
            }
            scan_end = start;
        }
        let mut tail = vec![0u8; (len - boundary) as usize];
        file.seek(SeekFrom::Start(boundary))
            .map_err(|error| event_log_error("seek preserve event tail", error.to_string()))?;
        probe_read_exact(&mut file, &mut tail)
            .map_err(|error| event_log_error("read preserve event tail", error.to_string()))?;
        let corrupt_name = format!("events.corrupt-{ts_unix}.jsonl");
        let corrupt_path = self.root.join(&corrupt_name);
        store::write_atomic_private(&corrupt_path, &tail, 0o600)
            .map_err(|error| map_store_error("preserve corrupt event tail", error))?;
        store::truncate_file(&path, boundary)
            .map_err(|error| map_store_error("truncate torn event tail", error))?;
        let mut marker = EventV2::new(
            ts_unix,
            0,
            "events.recovered",
            EventCategoryV2::System,
            "torn trailing event line preserved",
        )
        .with_data(json!({
            "corrupt_file": corrupt_name,
            "bytes": tail.len(),
        }));
        marker.detail = Some(marker.data.clone());
        Ok(Some(marker))
    }

    fn rotate_if_needed_locked(
        &self,
        loaded: &mut LoadedLog,
        incoming_len: usize,
        next_seq: u64,
    ) -> Result<bool, StageError> {
        let active = self.active_path();
        let size = loaded.active.size;
        if size == 0 || size + incoming_len as u64 <= self.config.max_active_bytes {
            return Ok(false);
        }
        let from_seq = loaded.active.first_seq;
        let to_seq = loaded.active.last_seq;
        if to_seq < from_seq {
            return Ok(false);
        }
        let archive_name = format!("events.{from_seq}-{to_seq}.jsonl");
        let archive_path = self.root.join(&archive_name);
        store::rename_file(&active, &archive_path)
            .map_err(|error| map_store_error("rotate active event log", error))?;
        let mut archive_meta = loaded.active.clone();
        archive_meta.name = archive_name;
        loaded.archives.push(archive_meta);
        loaded.archives.sort_by_key(|meta| meta.first_seq);
        loaded.active = SegmentMeta::empty("events.jsonl", next_seq);
        Ok(true)
    }

    fn prune_archives_locked(
        &self,
        loaded: &mut LoadedLog,
        now_unix: u64,
    ) -> Result<(), StageError> {
        let mut kept: Vec<(SegmentMeta, u64)> = Vec::new();
        for archive in loaded.archives.drain(..) {
            let expired = self.config.archive_retention_secs > 0
                && now_unix > archive.last_ts
                && now_unix.saturating_sub(archive.last_ts) > self.config.archive_retention_secs;
            if expired {
                let path = self.root.join(&archive.name);
                store::remove_file_if_exists(&path)
                    .map_err(|error| map_store_error("prune expired event archive", error))?;
                continue;
            }
            let size = archive.size;
            kept.push((archive, size));
        }
        let mut total_bytes: u64 = kept.iter().map(|(_, size)| *size).sum();
        while kept.len() > self.config.max_archives || total_bytes > DEFAULT_MAX_ARCHIVE_BYTES {
            if kept.is_empty() {
                break;
            }
            let (oldest, size) = kept.remove(0);
            let path = self.root.join(&oldest.name);
            store::remove_file_if_exists(&path)
                .map_err(|error| map_store_error("prune event archive", error))?;
            total_bytes = total_bytes.saturating_sub(size);
        }
        loaded.archives = kept.into_iter().map(|(archive, _)| archive).collect();
        loaded.retained_from_seq = loaded
            .archives
            .first()
            .map(|meta| meta.first_seq)
            .or_else(|| (!loaded.active.is_empty()).then_some(loaded.active.first_seq))
            .unwrap_or(loaded.next_seq);
        Ok(())
    }

    /// Prune expired archives and persist the new retained floor while preserving monotonic seq.
    pub fn prune_expired(&self, now_unix: u64) -> Result<u64, StageError> {
        let _operation = self
            .operation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _guard = store::lock_exclusive(&self.lock_path())
            .map_err(|error| map_store_error("lock event log", error))?;
        self.cache().loaded = None;
        let mut loaded = self.load_from_disk()?;
        let before = loaded.archives.len();
        let prior_floor = loaded.retained_from_seq;
        self.prune_archives_locked(&mut loaded, now_unix)?;
        let removed = before.saturating_sub(loaded.archives.len());
        let floor = loaded.retained_from_seq.max(prior_floor);
        loaded.retained_from_seq = floor;
        if removed > 0 {
            self.write_state(&loaded)?;
        }
        self.cache().loaded = Some(loaded);
        Ok(removed as u64)
    }

    pub fn recover_tail(&self, ts_unix: u64) -> Result<Option<EventV2>, StageError> {
        let _operation = self
            .operation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _guard = store::lock_exclusive(&self.lock_path())
            .map_err(|error| map_store_error("lock event log", error))?;
        let repaired = self.repair_torn_tail_locked(ts_unix)?;
        let mut marker_event = None;
        {
            let mut cache = self.cache();
            cache.loaded = None;
            let loaded_disk = self.load_from_disk()?;
            cache.loaded = Some(loaded_disk);
            let Some(loaded) = cache.loaded.as_mut() else {
                return Err(event_log_error(
                    "load event log",
                    "event log cache unavailable",
                ));
            };
            if let Some(marker) = repaired {
                marker_event = Some(self.append_locked(loaded, marker, ts_unix)?);
            } else {
                self.prune_archives_locked(loaded, ts_unix)?;
            }
        }
        if let Some(marker) = &marker_event {
            self.broadcast(marker);
        }
        Ok(marker_event)
    }

    pub fn append(&self, mut event: EventV2, now_unix: u64) -> Result<EventV2, StageError> {
        // Scrub before taking the lock: the redactor's cost scales with the event and must
        // never hold up readers, subscribers or heartbeats. `seq`/`event_id` are assigned
        // under the lock from log-internal counters.
        scrub_event(&self.redactor, &mut event);
        let _operation = self
            .operation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _guard = store::lock_exclusive(&self.lock_path())
            .map_err(|error| map_store_error("lock event log", error))?;
        let active_path = self.active_path();
        let disk_len = probe_metadata(&active_path)
            .map(|meta| meta.len())
            .unwrap_or(0);
        let cached_len = self
            .cache()
            .loaded
            .as_ref()
            .map(|loaded| loaded.active.size);
        let needs_repair = cached_len != Some(disk_len);
        let repaired = if needs_repair {
            self.repair_torn_tail_locked(now_unix)?
        } else {
            None
        };
        if needs_repair {
            self.cache().loaded = None;
        }
        let mut marker_event = None;
        let result = {
            let mut cache = self.cache();
            if cache.loaded.is_none() {
                let loaded = self.load_from_disk()?;
                cache.loaded = Some(loaded);
            }
            let Some(loaded) = cache.loaded.as_mut() else {
                return Err(event_log_error(
                    "load event log",
                    "event log cache unavailable",
                ));
            };
            if let Some(marker) = repaired {
                marker_event = Some(self.append_locked(loaded, marker, now_unix)?);
            }
            if event.ts_unix == 0 {
                event.ts_unix = now_unix;
            }
            let should_prune = {
                let last = self.inner.last_prune_unix.load(Ordering::Relaxed);
                now_unix >= last.saturating_add(300)
            };
            let event = self.append_locked(loaded, event, now_unix)?;
            if should_prune {
                self.inner
                    .last_prune_unix
                    .store(now_unix, Ordering::Relaxed);
                self.prune_archives_locked(loaded, now_unix)?;
            }
            event
        };
        if let Some(marker) = &marker_event {
            self.broadcast(marker);
        }
        self.broadcast(&result);
        Ok(result)
    }

    fn append_locked(
        &self,
        loaded: &mut LoadedLog,
        mut event: EventV2,
        now_unix: u64,
    ) -> Result<EventV2, StageError> {
        let seq = loaded.next_seq.max(1);
        event.schema_version = EVENT_SCHEMA_VERSION;
        event.seq = seq;
        event.event_id = format!("evt-{seq}");
        if event.ts_unix == 0 {
            event.ts_unix = now_unix;
        }
        // Already scrubbed: caller events in `append`, and recovery markers are built only from
        // log-internal names and counts.
        if event.detail.is_none() && !event.data.is_null() {
            event.detail = Some(event.data.clone());
        }
        let mut line = serde_json::to_string(&event)
            .map_err(|error| event_log_error("serialize event", error.to_string()))?;
        line.push('\n');
        let rotated = self.rotate_if_needed_locked(loaded, line.len(), seq)?;
        if rotated {
            self.prune_archives_locked(loaded, now_unix)?;
        }
        let offset = loaded.active.size;
        if loaded.active.is_empty() {
            loaded.active.first_seq = seq;
            loaded.active.offsets = vec![(seq, offset)];
        } else if (seq - loaded.active.first_seq).is_multiple_of(SPARSE_OFFSET_STRIDE) {
            loaded.active.offsets.push((seq, offset));
        }
        store::append_bytes_private(&self.active_path(), line.as_bytes(), 0o600)
            .map_err(|error| map_store_error("append event", error))?;
        store::sync_file(&self.active_path())
            .map_err(|error| map_store_error("sync event log", error))?;
        loaded.active.last_seq = seq;
        loaded.active.last_ts = event.ts_unix;
        loaded.active.size = offset + line.len() as u64;
        loaded.next_seq = seq.saturating_add(1);
        if rotated {
            self.write_state(loaded)?;
        }
        Ok(event)
    }

    fn broadcast(&self, event: &EventV2) {
        let mut subscribers = self
            .inner
            .subscribers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let capacity = self.config.subscriber_queue_frames.max(1);
        subscribers.retain(|slot| {
            if !slot.filter.matches(event) {
                return true;
            }
            let (lock, condition) = &*slot.queue;
            let mut queue = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if queue.closed {
                return false;
            }
            if queue.overflowed {
                return true;
            }
            if queue.events.len() >= capacity {
                queue.overflowed = true;
                queue.events.clear();
                condition.notify_all();
                return true;
            }
            queue.events.push_back(event.clone());
            condition.notify_one();
            true
        });
    }

    fn unsubscribe(&self, id: u64) {
        let mut subscribers = self
            .inner
            .subscribers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        subscribers.retain(|slot| slot.id != id);
    }

    pub fn subscribe(
        &self,
        since_seq: Option<u64>,
        filter: EventFilter,
    ) -> Result<Subscription, StageError> {
        let _operation = self
            .operation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (since, retained_from_seq) = {
            let mut cache = self.cache();
            if cache.loaded.is_none() {
                let loaded = self.load_from_disk()?;
                cache.loaded = Some(loaded);
            }
            let Some(loaded) = cache.loaded.as_ref() else {
                return Err(event_log_error(
                    "load event log",
                    "event log cache unavailable",
                ));
            };
            let since = match since_seq {
                Some(since) => {
                    if since.saturating_add(1) < loaded.retained_from_seq {
                        return Err(self.cursor_expired_error_with(
                            loaded.next_seq,
                            since,
                            loaded.retained_from_seq,
                        ));
                    }
                    since
                }
                None => loaded.retained_from_seq.saturating_sub(1),
            };
            (since, loaded.retained_from_seq)
        };
        let id = self.inner.next_subscriber_id.fetch_add(1, Ordering::SeqCst);
        let queue = Arc::new((
            Mutex::new(SubscriberQueue {
                events: VecDeque::new(),
                overflowed: false,
                closed: false,
            }),
            Condvar::new(),
        ));
        {
            let mut subscribers = self
                .inner
                .subscribers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            subscribers.push(SubscriberSlot {
                id,
                filter: filter.clone(),
                queue: queue.clone(),
            });
        }
        Ok(Subscription {
            log: self.clone(),
            id,
            queue,
            filter,
            last_seq: since,
            retained_from_seq,
        })
    }

    fn read_segment_lines(
        &self,
        meta: &mut SegmentMeta,
        effective_since: u64,
        filter: &EventFilter,
        page_limit: usize,
        events: &mut Vec<EventV2>,
        has_more: &mut bool,
    ) -> Result<(), StageError> {
        if meta.range_end() <= effective_since {
            return Ok(());
        }
        let start_offset = if effective_since < meta.first_seq {
            0
        } else {
            meta.offsets
                .iter()
                .rev()
                .find(|(seq, _)| *seq <= effective_since)
                .map(|(_, offset)| *offset)
                .unwrap_or(0)
        };
        let path = self.root.join(&meta.name);
        let mut file = match probe_open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(event_log_error(
                    "read event file",
                    format!("{}: {error}", path.display()),
                ))
            }
        };
        file.seek(SeekFrom::Start(start_offset))
            .map_err(|error| event_log_error("seek event file", error.to_string()))?;
        let mut reader = BufReader::new(file);
        loop {
            let mut line = String::new();
            let read = probe_read_line(&mut reader, &mut line).map_err(|error| {
                event_log_error("read event line", format!("{}: {error}", path.display()))
            })?;
            if read == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let event = parse_event_line(trimmed)?;
            if event.seq <= effective_since || !filter.matches(&event) {
                continue;
            }
            if events.len() >= page_limit {
                *has_more = true;
                return Ok(());
            }
            events.push(event);
        }
        Ok(())
    }

    pub fn read_after(
        &self,
        since_seq: Option<u64>,
        filter: &EventFilter,
        limit: Option<usize>,
        max_page: usize,
    ) -> Result<EventPage, StageError> {
        let _operation = self
            .operation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let disk_len = probe_metadata(&self.active_path())
            .map(|meta| meta.len())
            .unwrap_or(0);
        {
            let mut cache = self.cache();
            if cache
                .loaded
                .as_ref()
                .is_some_and(|loaded| loaded.active.size != disk_len)
            {
                cache.loaded = None;
            }
        }
        let mut cache = self.cache();
        if cache.loaded.is_none() {
            let loaded = self.load_from_disk()?;
            cache.loaded = Some(loaded);
        }
        let Some(loaded) = cache.loaded.as_mut() else {
            return Err(event_log_error(
                "load event log",
                "event log cache unavailable",
            ));
        };
        let effective_since = match since_seq {
            Some(since) => {
                if since.saturating_add(1) < loaded.retained_from_seq {
                    return Err(self.cursor_expired_error_with(
                        loaded.next_seq,
                        since,
                        loaded.retained_from_seq,
                    ));
                }
                since
            }
            None => loaded.retained_from_seq.saturating_sub(1),
        };
        let page_limit = limit.unwrap_or(max_page).clamp(1, max_page.max(1));
        let mut events = Vec::new();
        let mut has_more = false;
        for meta in loaded.archives.iter_mut() {
            self.read_segment_lines(
                meta,
                effective_since,
                filter,
                page_limit,
                &mut events,
                &mut has_more,
            )?;
            if has_more {
                break;
            }
        }
        if !has_more {
            self.read_segment_lines(
                &mut loaded.active,
                effective_since,
                filter,
                page_limit,
                &mut events,
                &mut has_more,
            )?;
        }
        let retained_from_seq = loaded.retained_from_seq;
        let next_seq = events
            .last()
            .map(|event| event.seq)
            .unwrap_or(effective_since);
        Ok(EventPage {
            events,
            next_seq,
            has_more,
            retained_from_seq,
        })
    }

    pub fn read_all_retained(
        &self,
        filter: &EventFilter,
        max_events: usize,
    ) -> Result<Vec<EventV2>, StageError> {
        let mut collected = Vec::new();
        let mut since: Option<u64> = None;
        loop {
            let page = self.read_after(since, filter, Some(max_events.min(200)), 200)?;
            if page.events.is_empty() {
                break;
            }
            let last = page.next_seq;
            collected.extend(page.events);
            if collected.len() >= max_events || !page.has_more {
                break;
            }
            since = Some(last);
        }
        collected.truncate(max_events);
        Ok(collected)
    }
}

/// Render a filter from optional list arguments.
pub fn filter_from_parts(
    category: Option<&str>,
    stage: Option<String>,
    run_id: Option<String>,
) -> Result<EventFilter, StageError> {
    let category = match category {
        Some(name) => Some(EventCategoryV2::from_name(name).ok_or_else(|| {
            let mut error = StageError::new(
                ErrorCode::RequestInvalid,
                Phase::Parse,
                format!("unknown event category '{name}'"),
            );
            error.details = json!({
                "category": name,
                "allowed": EventCategoryV2::ALL.iter().map(|item| item.as_str()).collect::<Vec<_>>(),
            });
            error
        })?),
        None => None,
    };
    Ok(EventFilter {
        category,
        stage,
        run_id,
    })
}

pub type EventIndex = BTreeMap<u64, EventV2>;
