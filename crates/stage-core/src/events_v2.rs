//! Durable v2 NDJSON event stream with monotonic cursors, replay, retention floor,
//! rotation and bounded subscriptions.
#![allow(clippy::result_large_err)]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::error::{ErrorCode, Phase, StageError};
use crate::evidence_v2::EventCategoryV2;
use crate::store;

pub const EVENT_SCHEMA_VERSION: u32 = 2;
pub const EVENT_STATE_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_ACTIVE_BYTES: u64 = 50 * 1024 * 1024;
pub const DEFAULT_MAX_ARCHIVES: usize = 5;
pub const DEFAULT_ARCHIVE_RETENTION_SECS: u64 = 90 * 24 * 60 * 60;

impl EventCategoryV2 {
    pub const ALL: [EventCategoryV2; 9] = [
        EventCategoryV2::Lease,
        EventCategoryV2::Stage,
        EventCategoryV2::Run,
        EventCategoryV2::Approval,
        EventCategoryV2::Evidence,
        EventCategoryV2::Mode,
        EventCategoryV2::Shadow,
        EventCategoryV2::Helper,
        EventCategoryV2::System,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            EventCategoryV2::Lease => "lease",
            EventCategoryV2::Stage => "stage",
            EventCategoryV2::Run => "run",
            EventCategoryV2::Approval => "approval",
            EventCategoryV2::Evidence => "evidence",
            EventCategoryV2::Mode => "mode",
            EventCategoryV2::Shadow => "shadow",
            EventCategoryV2::Helper => "helper",
            EventCategoryV2::System => "system",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|item| item.as_str() == name)
    }
}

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
    pub error_class: Option<crate::error::ErrorClass>,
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
}

impl EventV2 {
    #[allow(clippy::too_many_arguments)]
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
            subscriber_queue_frames: crate::api::DEFAULT_SUBSCRIBER_QUEUE_FRAMES,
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
struct EventState {
    schema_version: u32,
    next_seq: u64,
    retained_from_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ArchiveRange {
    path: PathBuf,
    from_seq: u64,
    to_seq: u64,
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
}

#[derive(Clone)]
pub struct EventLog {
    root: PathBuf,
    config: EventLogConfig,
    inner: Arc<EventLogInner>,
}

fn event_log_error(context: &str, message: impl Into<String>) -> StageError {
    StageError::new(
        ErrorCode::DaemonEventLogUnavailable,
        Phase::Report,
        format!("{context}: {}", message.into()),
    )
}

fn map_store_error(context: &str, error: StageError) -> StageError {
    event_log_error(context, error.message)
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
    Event(EventV2),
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
                return SubscriptionNext::Event(event);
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

impl EventLog {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_config(root, EventLogConfig::default())
    }

    pub fn with_config(root: impl Into<PathBuf>, config: EventLogConfig) -> Self {
        Self {
            root: root.into(),
            config,
            inner: Arc::new(EventLogInner {
                subscribers: Mutex::new(Vec::new()),
                next_subscriber_id: AtomicU64::new(1),
            }),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn active_path(&self) -> PathBuf {
        self.root.join("events.jsonl")
    }

    pub fn last_seq(&self) -> u64 {
        self.effective_state()
            .map(|(state, _)| state.next_seq.saturating_sub(1))
            .unwrap_or(0)
    }

    fn state_path(&self) -> PathBuf {
        self.root.join("events-state.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join("events.lock")
    }

    fn list_archives(&self) -> Result<Vec<ArchiveRange>, StageError> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(event_log_error("read archive dir", error.to_string())),
        };
        let mut archives = Vec::new();
        for entry in entries.flatten() {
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
            let Ok(from_seq) = from.parse::<u64>() else {
                continue;
            };
            let Ok(to_seq) = to.parse::<u64>() else {
                continue;
            };
            archives.push(ArchiveRange {
                path: entry.path(),
                from_seq,
                to_seq,
            });
        }
        archives.sort_by_key(|item| item.from_seq);
        Ok(archives)
    }

    fn read_state(&self) -> Result<Option<EventState>, StageError> {
        let text = match fs::read_to_string(self.state_path()) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(event_log_error("read event state", error.to_string())),
        };
        let state: EventState = serde_json::from_str(&text)
            .map_err(|error| event_log_error("parse event state", error.to_string()))?;
        if state.schema_version != EVENT_STATE_SCHEMA_VERSION {
            return Err(event_log_error(
                "event state schema",
                format!("unsupported schema {}", state.schema_version),
            ));
        }
        Ok(Some(state))
    }

    fn write_state(&self, state: &EventState) -> Result<(), StageError> {
        let mut text = serde_json::to_string_pretty(state)
            .map_err(|error| event_log_error("serialize event state", error.to_string()))?;
        text.push('\n');
        store::write_atomic(&self.state_path(), text.as_bytes(), 0o600)
            .map_err(|error| map_store_error("write event state", error))
    }

    fn last_seq_in_file(path: &Path) -> Result<Option<u64>, StageError> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(event_log_error("read event log", error.to_string())),
        };
        let last = text.lines().rev().find(|line| !line.trim().is_empty());
        let Some(line) = last else {
            return Ok(None);
        };
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            return Ok(None);
        };
        Ok(value.get("seq").and_then(Value::as_u64))
    }

    fn first_seq_in_file(path: &Path) -> Result<Option<u64>, StageError> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(event_log_error("read event log", error.to_string())),
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            if let Some(seq) = value.get("seq").and_then(Value::as_u64) {
                return Ok(Some(seq));
            }
        }
        Ok(None)
    }

    fn effective_state(&self) -> Result<(EventState, Vec<ArchiveRange>), StageError> {
        let archives = self.list_archives()?;
        let active_last = Self::last_seq_in_file(&self.active_path())?;
        let archive_last = archives.iter().map(|item| item.to_seq).max();
        let state = self.read_state()?;
        let mut next_seq = state
            .as_ref()
            .map(|item| item.next_seq)
            .unwrap_or(1)
            .max(active_last.map(|seq| seq + 1).unwrap_or(1))
            .max(archive_last.map(|seq| seq + 1).unwrap_or(1));
        if next_seq == 0 {
            next_seq = 1;
        }
        let active_first = Self::first_seq_in_file(&self.active_path())?;
        let retained_from_seq = archives
            .first()
            .map(|item| item.from_seq)
            .or(active_first)
            .unwrap_or(next_seq);
        let state = EventState {
            schema_version: EVENT_STATE_SCHEMA_VERSION,
            next_seq,
            retained_from_seq,
        };
        Ok((state, archives))
    }

    fn cursor_expired_error(&self, since_seq: u64, retained_from_seq: u64) -> StageError {
        let next_seq = self
            .effective_state()
            .map(|(state, _)| state.next_seq.saturating_sub(1))
            .unwrap_or(0);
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

    fn repair_torn_tail_locked(&self, ts_unix: u64) -> Result<Option<EventV2>, StageError> {
        let path = self.active_path();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(event_log_error("read active event log", error.to_string())),
        };
        if bytes.is_empty() || bytes.last() == Some(&b'\n') {
            return Ok(None);
        }
        let boundary = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map(|index| index + 1)
            .unwrap_or(0);
        let tail = &bytes[boundary..];
        let corrupt_name = format!("events.corrupt-{ts_unix}.jsonl");
        let corrupt_path = self.root.join(&corrupt_name);
        store::write_atomic(&corrupt_path, tail, 0o600)
            .map_err(|error| map_store_error("preserve corrupt event tail", error))?;
        store::truncate_file(&path, boundary as u64)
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
        state: &mut EventState,
        incoming_len: usize,
        ts_unix: u64,
    ) -> Result<(), StageError> {
        let active = self.active_path();
        let size = fs::metadata(&active).map(|meta| meta.len()).unwrap_or(0);
        if size == 0 || size + incoming_len as u64 <= self.config.max_active_bytes {
            return Ok(());
        }
        let content = match fs::read(&active) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(event_log_error(
                    "read active before rotate",
                    error.to_string(),
                ))
            }
        };
        let mut first_seq: Option<u64> = None;
        let mut last_seq: Option<u64> = None;
        for line in content.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            let Ok(value) = serde_json::from_slice::<Value>(line) else {
                continue;
            };
            if let Some(seq) = value.get("seq").and_then(Value::as_u64) {
                if first_seq.is_none() {
                    first_seq = Some(seq);
                }
                last_seq = Some(seq);
            }
        }
        let (Some(from_seq), Some(to_seq)) = (first_seq, last_seq) else {
            return Ok(());
        };
        let archive_name = format!("events.{from_seq}-{to_seq}.jsonl");
        let archive_path = self.root.join(&archive_name);
        store::rename_file(&active, &archive_path)
            .map_err(|error| map_store_error("rotate active event log", error))?;
        let _ = ts_unix;
        let mut archives = self.list_archives()?;
        while archives.len() > self.config.max_archives {
            let oldest = archives.remove(0);
            store::remove_file_if_exists(&oldest.path)
                .map_err(|error| map_store_error("prune old event archive", error))?;
        }
        state.retained_from_seq = archives
            .first()
            .map(|item| item.from_seq)
            .unwrap_or(from_seq);
        state.next_seq = state.next_seq.max(to_seq + 1);
        Ok(())
    }

    /// Recover a torn trailing active line before serving requests or appending.
    pub fn recover_tail(&self, ts_unix: u64) -> Result<Option<EventV2>, StageError> {
        let _guard = store::lock_exclusive(&self.lock_path())
            .map_err(|error| map_store_error("lock event log", error))?;
        let Some(marker) = self.repair_torn_tail_locked(ts_unix)? else {
            return Ok(None);
        };
        self.append_locked(marker, ts_unix).map(Some)
    }

    pub fn append(&self, mut event: EventV2, now_unix: u64) -> Result<EventV2, StageError> {
        let _guard = store::lock_exclusive(&self.lock_path())
            .map_err(|error| map_store_error("lock event log", error))?;
        if let Some(marker) = self.repair_torn_tail_locked(now_unix)? {
            let _ = self.append_locked(marker, now_unix)?;
        }
        if event.ts_unix == 0 {
            event.ts_unix = now_unix;
        }
        self.append_locked(event, now_unix)
    }

    fn append_locked(&self, mut event: EventV2, now_unix: u64) -> Result<EventV2, StageError> {
        let (mut state, _archives) = self.effective_state()?;
        let mut line = String::new();
        let seq = state.next_seq;
        event.schema_version = EVENT_SCHEMA_VERSION;
        event.seq = seq;
        event.event_id = format!("evt-{seq}");
        if event.ts_unix == 0 {
            event.ts_unix = now_unix;
        }
        if event.detail.is_none() && !event.data.is_null() {
            event.detail = Some(event.data.clone());
        }
        line.push_str(
            &serde_json::to_string(&event)
                .map_err(|error| event_log_error("serialize event", error.to_string()))?,
        );
        line.push('\n');
        self.rotate_if_needed_locked(&mut state, line.len(), event.ts_unix)?;
        let (mut state, _archives) = self.effective_state()?;
        let seq = state.next_seq.max(seq);
        event.seq = seq;
        event.event_id = format!("evt-{seq}");
        let line = format!(
            "{}\n",
            serde_json::to_string(&event)
                .map_err(|error| event_log_error("serialize event", error.to_string()))?
        );
        store::append_bytes(&self.active_path(), line.as_bytes(), 0o600)
            .map_err(|error| map_store_error("append event", error))?;
        store::sync_file(&self.active_path())
            .map_err(|error| map_store_error("sync event log", error))?;
        state.next_seq = seq + 1;
        self.write_state(&state)?;
        self.broadcast(&event);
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
        let (state, _archives) = self.effective_state()?;
        let since = match since_seq {
            Some(since) => {
                if since.saturating_add(1) < state.retained_from_seq {
                    return Err(self.cursor_expired_error(since, state.retained_from_seq));
                }
                since
            }
            None => state.retained_from_seq.saturating_sub(1),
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
            retained_from_seq: state.retained_from_seq,
        })
    }

    pub fn read_after(
        &self,
        since_seq: Option<u64>,
        filter: &EventFilter,
        limit: Option<usize>,
        max_page: usize,
    ) -> Result<EventPage, StageError> {
        let _guard = store::lock_shared(&self.lock_path())
            .map_err(|error| map_store_error("lock event log", error))?;
        let (state, archives) = self.effective_state()?;
        let effective_since = match since_seq {
            Some(since) => {
                if since.saturating_add(1) < state.retained_from_seq {
                    return Err(self.cursor_expired_error(since, state.retained_from_seq));
                }
                since
            }
            None => state.retained_from_seq.saturating_sub(1),
        };
        let page_limit = limit.unwrap_or(max_page).min(max_page.max(1));
        let mut paths: Vec<(PathBuf, Option<(u64, u64)>)> = archives
            .iter()
            .map(|item| (item.path.clone(), Some((item.from_seq, item.to_seq))))
            .collect();
        paths.push((self.active_path(), None));
        let mut events = Vec::new();
        let mut has_more = false;
        for (path, range) in paths {
            if let Some((_, to_seq)) = range {
                if to_seq <= effective_since {
                    continue;
                }
            }
            let text = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(event_log_error(
                        "read event file",
                        format!("{}: {error}", path.display()),
                    ))
                }
            };
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(event) = parse_event_line(trimmed) else {
                    continue;
                };
                if event.seq <= effective_since || !filter.matches(&event) {
                    continue;
                }
                if events.len() >= page_limit {
                    has_more = true;
                    break;
                }
                events.push(event);
            }
            if has_more {
                break;
            }
        }
        let next_seq = events
            .last()
            .map(|event| event.seq)
            .unwrap_or(effective_since);
        Ok(EventPage {
            events,
            next_seq,
            has_more,
            retained_from_seq: state.retained_from_seq,
        })
    }

    /// All retained events in chronological order (bounded by retention + rotation).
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

fn parse_event_line(line: &str) -> Result<EventV2, StageError> {
    let value: Value = serde_json::from_str(line)
        .map_err(|error| event_log_error("parse event line", error.to_string()))?;
    if value.get("schema_version").and_then(Value::as_u64) == Some(EVENT_SCHEMA_VERSION as u64) {
        return serde_json::from_value(value)
            .map_err(|error| event_log_error("event schema", error.to_string()));
    }
    let seq = value.get("seq").and_then(Value::as_u64).unwrap_or(0);
    let ts_unix = value.get("ts_unix").and_then(Value::as_u64).unwrap_or(0);
    let category_name = value
        .get("category")
        .and_then(Value::as_str)
        .unwrap_or("system");
    let category = EventCategoryV2::from_name(category_name).unwrap_or(EventCategoryV2::System);
    let action = value
        .get("action")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let message = action.clone().unwrap_or_else(|| String::from("event"));
    let ok = value.get("ok").and_then(Value::as_bool).unwrap_or(true);
    let mut event = EventV2::new(
        ts_unix,
        seq,
        action.clone().unwrap_or_else(|| message.clone()),
        category,
        message,
    );
    event.stage = value
        .get("stage")
        .and_then(Value::as_str)
        .map(str::to_owned);
    event.actor = value
        .get("actor")
        .and_then(Value::as_str)
        .map(str::to_owned);
    event.action = action;
    event.ok = ok;
    event.data = value.get("detail").cloned().unwrap_or(Value::Null);
    event.detail = None;
    Ok(event)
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
