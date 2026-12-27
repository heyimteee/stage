use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub use stage_core::api::IdempotencyScope;
use stage_core::durable::{self, DurableWriteClass};
use stage_core::error::{ErrorCode, Phase, ResidualState, StageError};
use stage_core::lifecycle::{LifecycleEvent, StageRuntime, StageState};
use stage_core::mode::ModeId;
use stage_platform::store;

pub const JOURNAL_SCHEMA_VERSION: u32 = 1;
pub const JOURNAL_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const IDEMPOTENCY_SCHEMA_VERSION: u32 = 1;
pub const MAX_JOURNAL_LINE_BYTES: usize = 1024 * 1024;
pub const DEFAULT_JOURNAL_MAX_ENTRIES: usize = 512;
pub const DEFAULT_JOURNAL_MAX_BYTES: u64 = 512 * 1024;
pub const DEFAULT_IDEMPOTENCY_MAX_RECORDS: usize = 256;
pub const DEFAULT_IDEMPOTENCY_TTL_SECS: u64 = 24 * 60 * 60;
pub const DEFAULT_SNAPSHOT_RUN_RECORDS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalLimits {
    pub max_entries: usize,
    pub max_bytes: u64,
    pub max_idempotency_records: usize,
    pub idempotency_ttl_secs: u64,
}

impl Default for JournalLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_JOURNAL_MAX_ENTRIES,
            max_bytes: DEFAULT_JOURNAL_MAX_BYTES,
            max_idempotency_records: DEFAULT_IDEMPOTENCY_MAX_RECORDS,
            idempotency_ttl_secs: DEFAULT_IDEMPOTENCY_TTL_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupVerdict {
    pub required: bool,
    pub residual: ResidualState,
}

impl Default for CleanupVerdict {
    fn default() -> Self {
        Self {
            required: true,
            residual: ResidualState::default(),
        }
    }
}

impl CleanupVerdict {
    pub fn not_required() -> Self {
        Self {
            required: false,
            residual: ResidualState::default(),
        }
    }

    pub fn from_residual(residual: ResidualState) -> Self {
        Self {
            required: true,
            residual,
        }
    }

    pub fn verified_clean(&self) -> bool {
        !self.required || self.residual.verified_clean()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JournalEvent {
    Header {
        generation: u64,
    },
    OpCreated {
        op_kind: String,
        stage: String,
        run_id: String,
        mode: ModeId,
        #[serde(default)]
        owner: String,
        params_hash: String,
        #[serde(default)]
        idempotency_scope: Option<IdempotencyScope>,
    },
    Phase {
        phase: String,
    },
    Transition {
        from: StageState,
        to: StageState,
        event: LifecycleEvent,
        epoch: u64,
        #[serde(default)]
        runtime: Option<StageRuntime>,
    },
    OutcomePending {
        outcome: Value,
    },
    OutcomeCommitted {
        outcome: Value,
        cleanup: CleanupVerdict,
    },
    OutcomeFailed {
        error: StageError,
        cleanup: CleanupVerdict,
    },
    OpCompleted {
        status: String,
        #[serde(default)]
        error_code: Option<ErrorCode>,
    },
    MutationIntent {
        scope: IdempotencyScope,
        params_hash: String,
        #[serde(default)]
        run_id: Option<String>,
        #[serde(default)]
        stage: Option<String>,
        #[serde(default)]
        mode: Option<ModeId>,
    },
    MutationLinked {
        scope: IdempotencyScope,
        run_id: String,
        #[serde(default)]
        stage: Option<String>,
        #[serde(default)]
        mode: Option<ModeId>,
    },
    MutationOutcome {
        scope: IdempotencyScope,
        outcome: Value,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMutation {
    pub scope: IdempotencyScope,
    pub op_id: String,
    pub params_hash: String,
    pub run_id: Option<String>,
    pub stage: Option<String>,
    pub mode: Option<ModeId>,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum MutationBegin {
    Execute {
        scope: IdempotencyScope,
        op_id: String,
    },
    Replay(Value),
    Pending {
        op_id: String,
        run_id: Option<String>,
        stage: Option<String>,
        mode: Option<ModeId>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub schema_version: u32,
    pub ts_unix: u64,
    pub op_id: String,
    #[serde(flatten)]
    pub event: JournalEvent,
}

impl JournalEntry {
    pub fn new(ts_unix: u64, op_id: impl Into<String>, event: JournalEvent) -> Self {
        Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            ts_unix,
            op_id: op_id.into(),
            event,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOperation {
    pub op_id: String,
    pub op_kind: String,
    pub stage: String,
    pub run_id: String,
    pub mode: ModeId,
    pub params_hash: String,
    pub idempotency_scope: Option<IdempotencyScope>,
    pub last_phase: String,
    pub last_transition: Option<(StageState, StageState, LifecycleEvent, u64)>,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalIdempotencyRecord {
    pub scope: IdempotencyScope,
    pub op_id: String,
    pub kind: String,
    pub params_hash: String,
    pub run_id: String,
    pub pending: Option<Value>,
    pub committed: Option<Value>,
    pub failed: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotIdempotencyRecord {
    pub record: JournalIdempotencyRecord,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalRunRecord {
    pub run_id: String,
    pub op_id: String,
    pub op_kind: String,
    pub stage: String,
    pub mode: ModeId,
    #[serde(default)]
    pub owner: String,
    pub params_hash: String,
    #[serde(default)]
    pub idempotency_scope: Option<IdempotencyScope>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default)]
    pub completed: bool,
    #[serde(default)]
    pub outcome: Option<Value>,
    #[serde(default)]
    pub failure: Option<StageError>,
    #[serde(default)]
    pub cleanup: Option<CleanupVerdict>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalSnapshot {
    pub schema_version: u32,
    pub generation: u64,
    #[serde(default)]
    pub stages: BTreeMap<String, StageRuntime>,
    #[serde(default)]
    pub known_stages: BTreeSet<String>,
    #[serde(default)]
    pub retained_entries: Vec<JournalEntry>,
    #[serde(default)]
    pub idempotency: BTreeMap<String, SnapshotIdempotencyRecord>,
    #[serde(default)]
    pub runs: BTreeMap<String, JournalRunRecord>,
}

struct RawJournal {
    generation: u64,
    entries: Vec<JournalEntry>,
}

fn journal_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Report, message)
}

#[derive(Default)]
struct IdempotencyAccum {
    scope: Option<IdempotencyScope>,
    op_id: String,
    kind: String,
    params_hash: String,
    run_id: String,
    pending: Option<Value>,
    committed: Option<Value>,
    failed: Option<Value>,
    updated_at_unix: u64,
}

impl IdempotencyAccum {
    fn scope(&self) -> IdempotencyScope {
        self.scope
            .clone()
            .unwrap_or_else(|| IdempotencyScope::new(0, "", ""))
    }

    fn into_record(self) -> (JournalIdempotencyRecord, u64) {
        let scope = self.scope();
        (
            JournalIdempotencyRecord {
                scope,
                op_id: self.op_id,
                kind: self.kind,
                params_hash: self.params_hash,
                run_id: self.run_id,
                pending: self.pending,
                committed: self.committed,
                failed: self.failed,
            },
            self.updated_at_unix,
        )
    }
}

fn collect_idempotency(
    entries: &[JournalEntry],
) -> BTreeMap<String, (JournalIdempotencyRecord, u64)> {
    let mut created: BTreeMap<String, (String, String, String, String, IdempotencyScope)> =
        BTreeMap::new();
    let mut records: BTreeMap<String, IdempotencyAccum> = BTreeMap::new();
    for entry in entries {
        match &entry.event {
            JournalEvent::OpCreated {
                op_kind,
                run_id,
                params_hash,
                idempotency_scope: Some(scope),
                ..
            } => {
                let key = scope.ledger_key();
                created.insert(
                    entry.op_id.clone(),
                    (
                        key.clone(),
                        op_kind.clone(),
                        params_hash.clone(),
                        run_id.clone(),
                        scope.clone(),
                    ),
                );
                records
                    .entry(key)
                    .and_modify(|item| {
                        item.updated_at_unix = item.updated_at_unix.max(entry.ts_unix)
                    })
                    .or_insert_with(|| IdempotencyAccum {
                        scope: Some(scope.clone()),
                        op_id: entry.op_id.clone(),
                        kind: op_kind.clone(),
                        params_hash: params_hash.clone(),
                        run_id: run_id.clone(),
                        pending: None,
                        committed: None,
                        failed: None,
                        updated_at_unix: entry.ts_unix,
                    });
            }
            JournalEvent::OutcomePending { outcome } => {
                if let Some((key, _, _, _, _)) = created.get(&entry.op_id) {
                    if let Some(item) = records.get_mut(key) {
                        item.pending = Some(outcome.clone());
                        item.updated_at_unix = item.updated_at_unix.max(entry.ts_unix);
                    }
                }
            }
            JournalEvent::OutcomeCommitted { outcome, .. } => {
                if let Some((key, _, _, _, _)) = created.get(&entry.op_id) {
                    if let Some(item) = records.get_mut(key) {
                        item.committed = Some(outcome.clone());
                        item.updated_at_unix = item.updated_at_unix.max(entry.ts_unix);
                    }
                }
            }
            JournalEvent::OutcomeFailed { error, .. } => {
                if let Some((key, _, _, _, _)) = created.get(&entry.op_id) {
                    if let Some(item) = records.get_mut(key) {
                        item.failed = Some(serde_json::to_value(error).unwrap_or(Value::Null));
                        item.updated_at_unix = item.updated_at_unix.max(entry.ts_unix);
                    }
                }
            }
            JournalEvent::MutationIntent {
                scope,
                params_hash,
                run_id,
                ..
            } => {
                let key = scope.ledger_key();
                records.insert(
                    key,
                    IdempotencyAccum {
                        scope: Some(scope.clone()),
                        op_id: entry.op_id.clone(),
                        kind: scope.op.clone(),
                        params_hash: params_hash.clone(),
                        run_id: run_id.clone().unwrap_or_default(),
                        pending: Some(serde_json::json!({"state": "in_flight"})),
                        committed: None,
                        failed: None,
                        updated_at_unix: entry.ts_unix,
                    },
                );
            }
            JournalEvent::MutationLinked { scope, run_id, .. } => {
                if let Some(item) = records.get_mut(&scope.ledger_key()) {
                    item.run_id = run_id.clone();
                    item.updated_at_unix = item.updated_at_unix.max(entry.ts_unix);
                }
            }
            JournalEvent::MutationOutcome { scope, outcome } => {
                if let Some(item) = records.get_mut(&scope.ledger_key()) {
                    item.pending = None;
                    item.committed = Some(outcome.clone());
                    item.updated_at_unix = item.updated_at_unix.max(entry.ts_unix);
                }
            }
            JournalEvent::Header { .. }
            | JournalEvent::OpCreated {
                idempotency_scope: None,
                ..
            }
            | JournalEvent::Phase { .. }
            | JournalEvent::Transition { .. }
            | JournalEvent::OpCompleted { .. } => {}
        }
    }
    records
        .into_iter()
        .map(|(key, accum)| (key, accum.into_record()))
        .collect()
}

fn apply_run_record(records: &mut BTreeMap<String, JournalRunRecord>, entry: &JournalEntry) {
    match &entry.event {
        JournalEvent::OpCreated {
            op_kind,
            stage,
            run_id,
            mode,
            owner,
            params_hash,
            idempotency_scope,
        } => {
            if run_id.is_empty() {
                return;
            }
            records.insert(
                run_id.clone(),
                JournalRunRecord {
                    run_id: run_id.clone(),
                    op_id: entry.op_id.clone(),
                    op_kind: op_kind.clone(),
                    stage: stage.clone(),
                    mode: *mode,
                    owner: owner.clone(),
                    params_hash: params_hash.clone(),
                    idempotency_scope: idempotency_scope.clone(),
                    created_at_unix: entry.ts_unix,
                    updated_at_unix: entry.ts_unix,
                    completed: false,
                    outcome: None,
                    failure: None,
                    cleanup: None,
                },
            );
        }
        JournalEvent::OutcomeCommitted { outcome, cleanup } => {
            let Some(run_id) = outcome
                .get("run_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
            else {
                return;
            };
            if let Some(record) = records.get_mut(&run_id) {
                record.outcome = Some(outcome.clone());
                record.cleanup = Some(cleanup.clone());
                record.updated_at_unix = record.updated_at_unix.max(entry.ts_unix);
            }
        }
        JournalEvent::OutcomeFailed { error, cleanup } => {
            if let Some(record) = records
                .values_mut()
                .find(|record| record.op_id == entry.op_id)
            {
                record.failure = Some(error.clone());
                record.cleanup = Some(cleanup.clone());
                record.updated_at_unix = record.updated_at_unix.max(entry.ts_unix);
            }
        }
        JournalEvent::OpCompleted { .. } => {
            if let Some(record) = records
                .values_mut()
                .find(|record| record.op_id == entry.op_id)
            {
                record.completed = true;
                record.updated_at_unix = record.updated_at_unix.max(entry.ts_unix);
            }
        }
        JournalEvent::MutationIntent { .. }
        | JournalEvent::MutationLinked { .. }
        | JournalEvent::MutationOutcome { .. } => {}
        _ => {}
    }
}

fn collect_run_records(entries: &[JournalEntry]) -> BTreeMap<String, JournalRunRecord> {
    let mut records = BTreeMap::new();
    for entry in entries {
        apply_run_record(&mut records, entry);
    }
    records
}

fn repair_journal_tail(path: &Path) -> Result<(), StageError> {
    durable::tag(
        "journal.tail_repair",
        DurableWriteClass::Authoritative,
        repair_journal_tail_inner(path),
    )
}

fn repair_journal_tail_inner(path: &Path) -> Result<(), StageError> {
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(journal_error(format!("open journal for repair: {error}"))),
    };
    let len = file
        .metadata()
        .map_err(|error| journal_error(format!("stat journal for repair: {error}")))?
        .len();
    if len == 0 {
        return Ok(());
    }
    file.seek(SeekFrom::End(-1))
        .map_err(|error| journal_error(format!("seek journal tail: {error}")))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)
        .map_err(|error| journal_error(format!("read journal tail: {error}")))?;
    if last[0] == b'\n' {
        return Ok(());
    }
    let scan_len = len.min(MAX_JOURNAL_LINE_BYTES as u64 + 1);
    let start = len - scan_len;
    file.seek(SeekFrom::Start(start))
        .map_err(|error| journal_error(format!("seek journal repair window: {error}")))?;
    let mut window = Vec::new();
    window
        .try_reserve_exact(scan_len as usize)
        .map_err(|error| journal_error(format!("reserve journal repair buffer: {error}")))?;
    window.resize(scan_len as usize, 0);
    file.read_exact(&mut window)
        .map_err(|error| journal_error(format!("read journal repair window: {error}")))?;
    let boundary = match window.iter().rposition(|byte| *byte == b'\n') {
        Some(index) => start + index as u64 + 1,
        None if len <= MAX_JOURNAL_LINE_BYTES as u64 => 0,
        None => {
            return Err(journal_error(format!(
                "journal trailing line exceeds {MAX_JOURNAL_LINE_BYTES} bytes"
            )))
        }
    };
    let tail_start = usize::try_from(boundary - start).unwrap_or(window.len());
    let tail = &window[tail_start..];
    if serde_json::from_slice::<JournalEntry>(tail).is_ok() {
        file.seek(SeekFrom::End(0))
            .map_err(|error| journal_error(format!("seek journal for repair: {error}")))?;
        file.write_all(b"\n")
            .map_err(|error| journal_error(format!("terminate journal line: {error}")))?;
    } else {
        file.set_len(boundary)
            .map_err(|error| journal_error(format!("truncate torn journal tail: {error}")))?;
    }
    file.sync_all()
        .map_err(|error| journal_error(format!("sync repaired journal: {error}")))?;
    durable::observe("journal.tail_repair", DurableWriteClass::Authoritative)
        .map_err(|error| journal_error(format!("repair journal tail: {error}")))?;
    Ok(())
}

fn read_journal_raw(path: &Path) -> Result<RawJournal, StageError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RawJournal {
                generation: 0,
                entries: Vec::new(),
            })
        }
        Err(error) => return Err(journal_error(format!("read journal: {error}"))),
    };
    let mut reader = BufReader::new(file);
    let mut line_number = 0usize;
    let mut generation = 0u64;
    let mut entries = Vec::new();
    loop {
        let mut line = Vec::new();
        let capped = stage_platform::line_reader::read_capped_line(
            &mut reader,
            MAX_JOURNAL_LINE_BYTES,
            &mut line,
        )
        .map_err(|error| journal_error(format!("read journal: {error}")))?;
        let complete_line = match capped {
            stage_platform::line_reader::CappedLine::Eof => break,
            stage_platform::line_reader::CappedLine::TooLong => {
                return Err(journal_error(format!(
                    "journal line {} exceeds {MAX_JOURNAL_LINE_BYTES} bytes",
                    line_number + 1
                )))
            }
            stage_platform::line_reader::CappedLine::Line => true,
            stage_platform::line_reader::CappedLine::Partial => false,
        };
        line_number += 1;
        let text = match String::from_utf8(line) {
            Ok(text) => text,
            Err(_) => {
                if complete_line {
                    return Err(journal_error(format!(
                        "journal line {line_number}: invalid UTF-8"
                    )));
                }
                continue;
            }
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<JournalEntry>(trimmed) {
            Ok(entry) => {
                if entry.schema_version != JOURNAL_SCHEMA_VERSION {
                    return Err(journal_error(format!(
                        "journal line {line_number} has unsupported schema version {}",
                        entry.schema_version
                    )));
                }
                match entry.event {
                    JournalEvent::Header { generation: value } => generation = value,
                    _ => entries.push(entry),
                }
            }
            Err(error) => {
                if complete_line || !error.is_eof() {
                    return Err(journal_error(format!(
                        "journal line {line_number}: {error}"
                    )));
                }
            }
        }
    }
    Ok(RawJournal {
        generation,
        entries,
    })
}

fn read_snapshot(path: &Path) -> Result<Option<JournalSnapshot>, StageError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(journal_error(format!("read journal snapshot: {error}"))),
    };
    let snapshot: JournalSnapshot = serde_json::from_str(&text).map_err(|error| {
        journal_error(format!(
            "journal snapshot {} is corrupt: {error}",
            path.display()
        ))
    })?;
    if snapshot.schema_version != JOURNAL_SNAPSHOT_SCHEMA_VERSION {
        return Err(journal_error(format!(
            "journal snapshot has unsupported schema version {}",
            snapshot.schema_version
        )));
    }
    Ok(Some(snapshot))
}

fn encode_journal(generation: u64, entries: &[JournalEntry]) -> Result<String, StageError> {
    let mut text = String::new();
    let header = JournalEntry::new(0, "", JournalEvent::Header { generation });
    let line = serde_json::to_string(&header)
        .map_err(|error| journal_error(format!("serialize journal header: {error}")))?;
    text.push_str(&line);
    text.push('\n');
    for entry in entries {
        let line = serde_json::to_string(entry)
            .map_err(|error| journal_error(format!("serialize journal entry: {error}")))?;
        if line.len() + 1 > MAX_JOURNAL_LINE_BYTES {
            return Err(journal_error(format!(
                "journal entry exceeds {MAX_JOURNAL_LINE_BYTES} bytes"
            )));
        }
        text.push_str(&line);
        text.push('\n');
    }
    Ok(text)
}

fn apply_runtime_transition(
    latest: &mut Option<StageRuntime>,
    stage: &str,
    entry: &JournalEntry,
    op_stages: &BTreeMap<String, String>,
) {
    if let JournalEvent::Transition {
        to, epoch, runtime, ..
    } = &entry.event
    {
        let entry_stage = runtime
            .as_ref()
            .map(|value| value.stage.clone())
            .or_else(|| op_stages.get(&entry.op_id).cloned());
        if entry_stage.as_deref() != Some(stage) {
            return;
        }
        if let Some(snapshot) = runtime {
            *latest = Some(snapshot.clone());
        } else {
            let mut next = latest
                .clone()
                .unwrap_or_else(|| StageRuntime::new(stage, entry.ts_unix));
            next.state = *to;
            next.epoch = *epoch;
            next.active_op = match to {
                StageState::Idle | StageState::Down | StageState::Failed | StageState::Ready => {
                    None
                }
                _ => Some(entry.op_id.clone()),
            };
            next.updated_at_unix = entry.ts_unix;
            *latest = Some(next);
        }
    }
}

#[derive(Debug, Clone)]
struct CachedJournal {
    snapshot: Option<JournalSnapshot>,
    active: Vec<JournalEntry>,
    journal_generation: u64,
}

#[derive(Debug, Default)]
struct JournalCache {
    loaded: Option<CachedJournal>,
    journal_sig: Option<(u64, u128)>,
    snapshot_sig: Option<(u64, u128)>,
}

fn file_sig(path: &Path) -> Option<(u64, u128)> {
    fs::metadata(path).ok().map(|metadata| {
        let mtime = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        (metadata.len(), mtime)
    })
}

fn ledger_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Report, message)
}

pub struct Journal {
    path: PathBuf,
    limits: JournalLimits,
    cache: Arc<Mutex<JournalCache>>,
}

impl std::fmt::Debug for Journal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Journal")
            .field("path", &self.path)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Clone for Journal {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            limits: self.limits,
            cache: self.cache.clone(),
        }
    }
}

impl Journal {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::with_limits(path, JournalLimits::default())
    }

    pub fn with_limits(path: impl Into<PathBuf>, limits: JournalLimits) -> Self {
        Self {
            path: path.into(),
            limits,
            cache: Arc::new(Mutex::new(JournalCache::default())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn limits(&self) -> JournalLimits {
        self.limits
    }

    pub fn snapshot_path(&self) -> PathBuf {
        let file_name = self
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("journal.jsonl"));
        let snapshot_name = file_name
            .strip_suffix(".jsonl")
            .map(|stem| format!("{stem}.snapshot.json"))
            .unwrap_or_else(|| format!("{file_name}.snapshot.json"));
        self.path.with_file_name(snapshot_name)
    }

    fn lock_path(&self) -> PathBuf {
        let file_name = self
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("journal.jsonl"));
        let lock_name = file_name
            .strip_suffix(".jsonl")
            .map(|stem| format!("{stem}.lock"))
            .unwrap_or_else(|| format!("{file_name}.lock"));
        self.path.with_file_name(lock_name)
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, JournalCache> {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn read_disk(&self) -> Result<CachedJournal, StageError> {
        let snapshot = read_snapshot(&self.snapshot_path())?;
        let raw = read_journal_raw(&self.path)?;
        match snapshot {
            Some(snapshot) if raw.generation < snapshot.generation => Ok(CachedJournal {
                active: snapshot.retained_entries.clone(),
                snapshot: Some(snapshot),
                journal_generation: raw.generation,
            }),
            Some(snapshot) if raw.generation == snapshot.generation => Ok(CachedJournal {
                snapshot: Some(snapshot),
                active: raw.entries,
                journal_generation: raw.generation,
            }),
            Some(snapshot) => Err(journal_error(format!(
                "journal generation {} exceeds snapshot generation {}",
                raw.generation, snapshot.generation
            ))),
            None => Ok(CachedJournal {
                snapshot: None,
                active: raw.entries,
                journal_generation: raw.generation,
            }),
        }
    }

    fn refresh_unlocked(
        &self,
        cache: &mut JournalCache,
        repair: bool,
    ) -> Result<CachedJournal, StageError> {
        let journal_sig = file_sig(&self.path);
        let snapshot_sig = file_sig(&self.snapshot_path());
        if let Some(loaded) = &cache.loaded {
            if cache.journal_sig == journal_sig && cache.snapshot_sig == snapshot_sig {
                return Ok(loaded.clone());
            }
        }
        if repair {
            repair_journal_tail(&self.path)?;
        }
        let loaded = self.read_disk()?;
        let journal_sig = file_sig(&self.path);
        let snapshot_sig = file_sig(&self.snapshot_path());
        cache.loaded = Some(loaded.clone());
        cache.journal_sig = journal_sig;
        cache.snapshot_sig = snapshot_sig;
        Ok(loaded)
    }

    fn load_cached(&self) -> Result<CachedJournal, StageError> {
        let journal_sig = file_sig(&self.path);
        let snapshot_sig = file_sig(&self.snapshot_path());
        {
            let cache = self.cache();
            if let Some(loaded) = &cache.loaded {
                if cache.journal_sig == journal_sig && cache.snapshot_sig == snapshot_sig {
                    return Ok(loaded.clone());
                }
            }
        }
        let _guard = store::lock_shared(&self.lock_path())?;
        let mut cache = self.cache();
        self.refresh_unlocked(&mut cache, false)
    }

    fn write_loaded_into_cache(&self, cache: &mut JournalCache, loaded: CachedJournal) {
        cache.loaded = Some(loaded);
        cache.journal_sig = file_sig(&self.path);
        cache.snapshot_sig = file_sig(&self.snapshot_path());
    }

    fn ensure_journal_generation_unlocked(
        &self,
        cache: &mut JournalCache,
    ) -> Result<(), StageError> {
        let loaded = self.refresh_unlocked(cache, true)?;
        let Some(snapshot) = loaded.snapshot.clone() else {
            return Ok(());
        };
        if loaded.journal_generation == snapshot.generation {
            return Ok(());
        }
        if loaded.journal_generation > snapshot.generation {
            return Err(journal_error(format!(
                "journal generation {} exceeds snapshot generation {}",
                loaded.journal_generation, snapshot.generation
            )));
        }
        let text = encode_journal(snapshot.generation, &snapshot.retained_entries)?;
        store::write_atomic_private(&self.path, text.as_bytes(), 0o600)?;
        durable::observe(
            "journal.generation_repair",
            DurableWriteClass::Authoritative,
        )
        .map_err(|error| {
            durable::tag_error(
                journal_error(format!("repair journal generation: {error}")),
                "journal.generation_repair",
                DurableWriteClass::Authoritative,
            )
        })?;
        let generation = snapshot.generation;
        let repaired = CachedJournal {
            active: snapshot.retained_entries.clone(),
            snapshot: Some(snapshot),
            journal_generation: generation,
        };
        self.write_loaded_into_cache(cache, repaired);
        Ok(())
    }

    fn append_unlocked(
        &self,
        cache: &mut JournalCache,
        entry: &JournalEntry,
    ) -> Result<(), StageError> {
        self.ensure_journal_generation_unlocked(cache)?;
        repair_journal_tail(&self.path)?;
        let mut line = serde_json::to_string(entry)
            .map_err(|error| journal_error(format!("serialize journal entry: {error}")))?;
        line.push('\n');
        if line.len() > MAX_JOURNAL_LINE_BYTES {
            return Err(journal_error(format!(
                "journal entry exceeds {MAX_JOURNAL_LINE_BYTES} bytes"
            )));
        }
        store::append_bytes_private(&self.path, line.as_bytes(), 0o600)?;
        if let Some(loaded) = &mut cache.loaded {
            loaded.active.push(entry.clone());
        }
        cache.journal_sig = file_sig(&self.path);
        Ok(())
    }

    fn sync_unlocked(&self) -> Result<(), StageError> {
        store::sync_file(&self.path)?;
        Ok(())
    }

    fn journal_entry_kind(entry: &JournalEntry) -> String {
        match &entry.event {
            JournalEvent::Header { .. } => String::from("header"),
            JournalEvent::OpCreated { .. } => String::from("op_created"),
            JournalEvent::Phase { phase } => format!("phase.{phase}"),
            JournalEvent::Transition { event, .. } => format!("transition.{}", event.as_str()),
            JournalEvent::OutcomePending { .. } => String::from("outcome_pending"),
            JournalEvent::OutcomeCommitted { .. } => String::from("outcome_committed"),
            JournalEvent::OutcomeFailed { .. } => String::from("outcome_failed"),
            JournalEvent::OpCompleted { .. } => String::from("op_completed"),
            JournalEvent::MutationIntent { .. } => String::from("mutation_intent"),
            JournalEvent::MutationLinked { .. } => String::from("mutation_linked"),
            JournalEvent::MutationOutcome { .. } => String::from("mutation_outcome"),
        }
    }

    fn append_synced_unlocked(
        &self,
        cache: &mut JournalCache,
        entry: &JournalEntry,
    ) -> Result<(), StageError> {
        let kind = Self::journal_entry_kind(entry);
        self.append_unlocked(cache, entry)?;
        durable::observe("journal.append", DurableWriteClass::Authoritative).map_err(|error| {
            durable::tag_error(
                journal_error(format!("append journal entry: {error}")),
                "journal.append",
                DurableWriteClass::Authoritative,
            )
        })?;
        self.sync_unlocked()?;
        cache.journal_sig = file_sig(&self.path);
        durable::observe("journal.sync", DurableWriteClass::Authoritative).map_err(|error| {
            durable::tag_error(
                journal_error(format!("sync journal: {error}")),
                "journal.sync",
                DurableWriteClass::Authoritative,
            )
        })?;
        let synced_boundary = format!("journal.append_synced.{kind}");
        durable::observe(&synced_boundary, DurableWriteClass::Authoritative).map_err(|error| {
            durable::tag_error(
                journal_error(format!("append synced journal entry: {error}")),
                &synced_boundary,
                DurableWriteClass::Authoritative,
            )
        })?;
        self.maybe_compact_unlocked(cache, entry.ts_unix)
    }

    pub fn append(&self, entry: &JournalEntry) -> Result<(), StageError> {
        let _guard = store::lock_exclusive(&self.lock_path())?;
        let mut cache = self.cache();
        self.append_unlocked(&mut cache, entry)?;
        durable::observe("journal.append", DurableWriteClass::Authoritative).map_err(|error| {
            durable::tag_error(
                journal_error(format!("append journal entry: {error}")),
                "journal.append",
                DurableWriteClass::Authoritative,
            )
        })?;
        Ok(())
    }

    pub fn sync(&self) -> Result<(), StageError> {
        let _guard = store::lock_exclusive(&self.lock_path())?;
        self.sync_unlocked()?;
        durable::observe("journal.sync", DurableWriteClass::Authoritative).map_err(|error| {
            durable::tag_error(
                journal_error(format!("sync journal: {error}")),
                "journal.sync",
                DurableWriteClass::Authoritative,
            )
        })?;
        Ok(())
    }

    pub fn append_synced(&self, entry: &JournalEntry) -> Result<(), StageError> {
        let _guard = store::lock_exclusive(&self.lock_path())?;
        let mut cache = self.cache();
        self.append_synced_unlocked(&mut cache, entry)
    }

    fn maybe_compact_unlocked(
        &self,
        cache: &mut JournalCache,
        now_unix: u64,
    ) -> Result<(), StageError> {
        let loaded = self.refresh_unlocked(cache, true)?;
        let file_len = cache.journal_sig.map(|sig| sig.0).unwrap_or(0);
        if loaded.active.len() <= self.limits.max_entries && file_len <= self.limits.max_bytes {
            return Ok(());
        }
        self.compact_loaded_unlocked(cache, loaded, now_unix)
    }

    /// Compact terminal operations into the journal snapshot and rewrite the active journal.
    /// Idempotency records and latest stage runtimes are retained in the bounded snapshot.
    pub fn compact(&self, now_unix: u64) -> Result<(), StageError> {
        let _guard = store::lock_exclusive(&self.lock_path())?;
        let mut cache = self.cache();
        let loaded = self.refresh_unlocked(&mut cache, true)?;
        self.compact_loaded_unlocked(&mut cache, loaded, now_unix)
    }

    fn compact_loaded_unlocked(
        &self,
        cache: &mut JournalCache,
        loaded: CachedJournal,
        now_unix: u64,
    ) -> Result<(), StageError> {
        let old_snapshot = loaded.snapshot.clone();
        let mut stages = old_snapshot
            .as_ref()
            .map(|snapshot| snapshot.stages.clone())
            .unwrap_or_default();
        let mut known_stages = old_snapshot
            .as_ref()
            .map(|snapshot| snapshot.known_stages.clone())
            .unwrap_or_default();
        let mut op_stages: BTreeMap<String, String> = BTreeMap::new();
        for entry in &loaded.active {
            if let JournalEvent::OpCreated { stage, .. } = &entry.event {
                op_stages.insert(entry.op_id.clone(), stage.clone());
                known_stages.insert(stage.clone());
            }
        }
        for stage in stages.keys() {
            known_stages.insert(stage.clone());
        }
        let mut stage_names: BTreeSet<String> = stages.keys().cloned().collect();
        stage_names.extend(known_stages.iter().cloned());
        for entry in &loaded.active {
            if let JournalEvent::Transition {
                runtime: Some(runtime),
                ..
            } = &entry.event
            {
                stage_names.insert(runtime.stage.clone());
            }
        }
        for stage in stage_names {
            let mut latest = stages.get(&stage).cloned();
            for entry in &loaded.active {
                apply_runtime_transition(&mut latest, &stage, entry, &op_stages);
            }
            if let Some(updated) = latest {
                stages.insert(stage, updated);
            }
        }
        let mut completed_ops = BTreeSet::new();
        for entry in &loaded.active {
            if matches!(
                entry.event,
                JournalEvent::OpCompleted { .. } | JournalEvent::MutationOutcome { .. }
            ) {
                completed_ops.insert(entry.op_id.clone());
            }
        }
        let retained_entries: Vec<JournalEntry> = loaded
            .active
            .iter()
            .filter(|entry| !completed_ops.contains(&entry.op_id))
            .cloned()
            .collect();
        let active_idempotency = collect_idempotency(&loaded.active);
        let mut idempotency = old_snapshot
            .as_ref()
            .map(|snapshot| snapshot.idempotency.clone())
            .unwrap_or_default();
        for (key, (record, updated_at_unix)) in active_idempotency {
            if completed_ops.contains(&record.op_id) {
                idempotency.insert(
                    key,
                    SnapshotIdempotencyRecord {
                        record,
                        updated_at_unix,
                    },
                );
            }
        }
        let ttl = self.limits.idempotency_ttl_secs;
        idempotency.retain(|_, item| {
            now_unix <= item.updated_at_unix || now_unix.saturating_sub(item.updated_at_unix) <= ttl
        });
        if idempotency.len() > self.limits.max_idempotency_records {
            let mut ordered: Vec<(u64, String)> = idempotency
                .iter()
                .map(|(key, item)| (item.updated_at_unix, key.clone()))
                .collect();
            ordered.sort();
            let drop_count = idempotency.len() - self.limits.max_idempotency_records;
            for (_, key) in ordered.into_iter().take(drop_count) {
                idempotency.remove(&key);
            }
        }
        let mut runs = old_snapshot
            .as_ref()
            .map(|snapshot| snapshot.runs.clone())
            .unwrap_or_default();
        let active_runs = collect_run_records(&loaded.active);
        for (run_id, record) in active_runs {
            if completed_ops.contains(&record.op_id) {
                runs.insert(run_id, record);
            }
        }
        if runs.len() > DEFAULT_SNAPSHOT_RUN_RECORDS {
            let mut ordered: Vec<(u64, String)> = runs
                .iter()
                .map(|(run_id, record)| (record.updated_at_unix, run_id.clone()))
                .collect();
            ordered.sort();
            let drop_count = runs.len() - DEFAULT_SNAPSHOT_RUN_RECORDS;
            for (_, run_id) in ordered.into_iter().take(drop_count) {
                runs.remove(&run_id);
            }
        }
        let old_generation = old_snapshot
            .as_ref()
            .map(|snapshot| snapshot.generation)
            .unwrap_or(0);
        let generation = old_generation
            .checked_add(1)
            .ok_or_else(|| journal_error("journal snapshot generation overflow"))?;
        let snapshot = JournalSnapshot {
            schema_version: JOURNAL_SNAPSHOT_SCHEMA_VERSION,
            generation,
            stages,
            known_stages,
            retained_entries: retained_entries.clone(),
            idempotency,
            runs,
        };
        let mut snapshot_text = serde_json::to_string_pretty(&snapshot)
            .map_err(|error| journal_error(format!("serialize journal snapshot: {error}")))?;
        snapshot_text.push('\n');
        store::write_atomic_private(&self.snapshot_path(), snapshot_text.as_bytes(), 0o600)?;
        durable::observe(
            "journal.compact_snapshot_published",
            DurableWriteClass::Authoritative,
        )
        .map_err(|error| {
            durable::tag_error(
                journal_error(format!("publish journal snapshot: {error}")),
                "journal.compact_snapshot_published",
                DurableWriteClass::Authoritative,
            )
        })?;
        let journal_text = encode_journal(generation, &retained_entries)?;
        store::write_atomic_private(&self.path, journal_text.as_bytes(), 0o600)?;
        durable::observe(
            "journal.compact_journal_published",
            DurableWriteClass::Authoritative,
        )
        .map_err(|error| {
            durable::tag_error(
                journal_error(format!("publish compacted journal: {error}")),
                "journal.compact_journal_published",
                DurableWriteClass::Authoritative,
            )
        })?;
        let updated = CachedJournal {
            snapshot: Some(snapshot),
            active: retained_entries,
            journal_generation: generation,
        };
        self.write_loaded_into_cache(cache, updated);
        Ok(())
    }

    pub fn replay_stage(
        &self,
        stage: &str,
        _now_unix: u64,
    ) -> Result<Option<StageRuntime>, StageError> {
        let loaded = self.load_cached()?;
        let mut op_stages: BTreeMap<String, String> = BTreeMap::new();
        let mut latest: Option<StageRuntime> = loaded
            .snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.stages.get(stage).cloned());
        for entry in &loaded.active {
            match &entry.event {
                JournalEvent::OpCreated {
                    stage: op_stage, ..
                } => {
                    op_stages.insert(entry.op_id.clone(), op_stage.clone());
                }
                JournalEvent::Transition {
                    to, epoch, runtime, ..
                } => {
                    let entry_stage = runtime
                        .as_ref()
                        .map(|value| value.stage.clone())
                        .or_else(|| op_stages.get(&entry.op_id).cloned());
                    if entry_stage.as_deref() != Some(stage) {
                        continue;
                    }
                    if let Some(snapshot) = runtime {
                        latest = Some(snapshot.clone());
                    } else {
                        let mut next = latest
                            .clone()
                            .unwrap_or_else(|| StageRuntime::new(stage, entry.ts_unix));
                        next.state = *to;
                        next.epoch = *epoch;
                        next.active_op = match to {
                            StageState::Idle
                            | StageState::Down
                            | StageState::Failed
                            | StageState::Ready => None,
                            _ => Some(entry.op_id.clone()),
                        };
                        next.updated_at_unix = entry.ts_unix;
                        latest = Some(next);
                    }
                }
                _ => {}
            }
        }
        Ok(latest)
    }

    pub fn known_stages(&self) -> Result<Vec<String>, StageError> {
        let loaded = self.load_cached()?;
        let mut stages: BTreeSet<String> = loaded
            .snapshot
            .as_ref()
            .map(|snapshot| snapshot.known_stages.clone())
            .unwrap_or_default();
        for entry in &loaded.active {
            if let JournalEvent::OpCreated { stage, .. } = &entry.event {
                stages.insert(stage.clone());
            }
        }
        Ok(stages.into_iter().collect())
    }

    pub fn pending_outcome(&self, op_id: &str) -> Result<Option<Value>, StageError> {
        let loaded = self.load_cached()?;
        let mut pending = None;
        for entry in &loaded.active {
            if entry.op_id == op_id {
                if let JournalEvent::OutcomePending { outcome } = &entry.event {
                    pending = Some(outcome.clone());
                }
            }
        }
        Ok(pending)
    }

    pub fn idempotency_record(
        &self,
        scope: &IdempotencyScope,
    ) -> Result<Option<JournalIdempotencyRecord>, StageError> {
        let loaded = self.load_cached()?;
        Ok(Self::lookup_idempotency(&loaded, scope))
    }

    fn lookup_idempotency(
        loaded: &CachedJournal,
        scope: &IdempotencyScope,
    ) -> Option<JournalIdempotencyRecord> {
        let key = scope.ledger_key();
        let active = collect_idempotency(&loaded.active);
        if let Some((record, _)) = active.get(&key) {
            return Some(record.clone());
        }
        loaded
            .snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.idempotency.get(&key).cloned())
            .map(|item| item.record)
    }

    pub fn mutation_begin(
        &self,
        scope: &IdempotencyScope,
        params_hash: &str,
        now_unix: u64,
    ) -> Result<MutationBegin, StageError> {
        let _guard = store::lock_exclusive(&self.lock_path())?;
        let mut cache = self.cache();
        let loaded = self.refresh_unlocked(&mut cache, true)?;
        if let Some(record) = Self::lookup_idempotency(&loaded, scope) {
            if record.params_hash != params_hash {
                let mut error = ledger_error(
                    ErrorCode::DaemonIdempotencyConflict,
                    format!(
                        "idempotency key for operation '{}' was already used with different parameters",
                        scope.op
                    ),
                );
                error.details = serde_json::json!({
                    "key": scope.key,
                    "operation": scope.op,
                    "existing_operation": record.scope.op,
                    "params_hash": params_hash,
                    "existing_params_hash": record.params_hash,
                });
                return Err(error);
            }
            if let Some(outcome) = record.committed {
                return Ok(MutationBegin::Replay(outcome));
            }
            if let Some(failed) = record.failed {
                let mut failure: StageError = serde_json::from_value(failed).map_err(|error| {
                    journal_error(format!("mutation failure record is corrupt: {error}"))
                })?;
                failure.details = serde_json::json!({
                    "key": scope.key,
                    "operation": scope.op,
                    "status": "failed",
                    "recoverable": false,
                });
                return Err(failure);
            }
            let mut run_id = if record.run_id.is_empty() {
                None
            } else {
                Some(record.run_id.clone())
            };
            let mut stage = None;
            let mut mode = None;
            for entry in &loaded.active {
                match &entry.event {
                    JournalEvent::MutationIntent {
                        scope: entry_scope,
                        run_id: entry_run,
                        stage: entry_stage,
                        mode: entry_mode,
                        ..
                    } if entry_scope == scope => {
                        if let Some(value) = entry_run {
                            run_id = Some(value.clone());
                        }
                        stage = entry_stage.clone();
                        mode = *entry_mode;
                    }
                    JournalEvent::MutationLinked {
                        scope: entry_scope,
                        run_id: entry_run,
                        stage: entry_stage,
                        mode: entry_mode,
                    } if entry_scope == scope => {
                        run_id = Some(entry_run.clone());
                        if entry_stage.is_some() {
                            stage = entry_stage.clone();
                        }
                        if entry_mode.is_some() {
                            mode = *entry_mode;
                        }
                    }
                    _ => {}
                }
            }
            return Ok(MutationBegin::Pending {
                op_id: record.op_id,
                run_id,
                stage,
                mode,
            });
        }
        let hash = stage_core::evidence_v2::sha256_hex(scope.ledger_key().as_bytes());
        let op_id = format!("mut-{}", &hash[..16]);
        let entry = JournalEntry::new(
            now_unix,
            &op_id,
            JournalEvent::MutationIntent {
                scope: scope.clone(),
                params_hash: params_hash.to_owned(),
                run_id: None,
                stage: None,
                mode: None,
            },
        );
        self.append_synced_unlocked(&mut cache, &entry)?;
        Ok(MutationBegin::Execute {
            scope: scope.clone(),
            op_id,
        })
    }

    pub fn mutation_link_run(
        &self,
        scope: &IdempotencyScope,
        run_id: &str,
        stage: Option<&str>,
        mode: Option<ModeId>,
        now_unix: u64,
    ) -> Result<(), StageError> {
        let _guard = store::lock_exclusive(&self.lock_path())?;
        let mut cache = self.cache();
        let loaded = self.refresh_unlocked(&mut cache, true)?;
        let op_id = loaded
            .active
            .iter()
            .find_map(|entry| match &entry.event {
                JournalEvent::MutationIntent {
                    scope: entry_scope, ..
                } if entry_scope == scope => Some(entry.op_id.clone()),
                _ => None,
            })
            .or_else(|| {
                loaded.snapshot.as_ref().and_then(|snapshot| {
                    snapshot
                        .retained_entries
                        .iter()
                        .find_map(|entry| match &entry.event {
                            JournalEvent::MutationIntent {
                                scope: entry_scope, ..
                            } if entry_scope == scope => Some(entry.op_id.clone()),
                            _ => None,
                        })
                })
            })
            .ok_or_else(|| {
                ledger_error(
                    ErrorCode::HarnessInvariantViolation,
                    format!(
                        "mutation intent for '{}' key '{}' not found for run link",
                        scope.op, scope.key
                    ),
                )
            })?;
        let entry = JournalEntry::new(
            now_unix,
            &op_id,
            JournalEvent::MutationLinked {
                scope: scope.clone(),
                run_id: run_id.to_owned(),
                stage: stage.map(str::to_owned),
                mode,
            },
        );
        self.append_synced_unlocked(&mut cache, &entry)
    }

    pub fn mutation_complete(
        &self,
        scope: &IdempotencyScope,
        outcome: Value,
        now_unix: u64,
    ) -> Result<(), StageError> {
        let _guard = store::lock_exclusive(&self.lock_path())?;
        let mut cache = self.cache();
        let loaded = self.refresh_unlocked(&mut cache, true)?;
        if let Some(record) = Self::lookup_idempotency(&loaded, scope) {
            if record.committed.is_some() {
                return Ok(());
            }
        }
        let op_id = loaded
            .active
            .iter()
            .find_map(|entry| match &entry.event {
                JournalEvent::MutationIntent {
                    scope: entry_scope, ..
                } if entry_scope == scope => Some(entry.op_id.clone()),
                _ => None,
            })
            .or_else(|| {
                loaded.snapshot.as_ref().and_then(|snapshot| {
                    snapshot
                        .retained_entries
                        .iter()
                        .find_map(|entry| match &entry.event {
                            JournalEvent::MutationIntent {
                                scope: entry_scope, ..
                            } if entry_scope == scope => Some(entry.op_id.clone()),
                            _ => None,
                        })
                })
            })
            .ok_or_else(|| {
                ledger_error(
                    ErrorCode::HarnessInvariantViolation,
                    format!(
                        "mutation intent for '{}' key '{}' not found for completion",
                        scope.op, scope.key
                    ),
                )
            })?;
        let entry = JournalEntry::new(
            now_unix,
            &op_id,
            JournalEvent::MutationOutcome {
                scope: scope.clone(),
                outcome,
            },
        );
        self.append_synced_unlocked(&mut cache, &entry)
    }

    pub fn pending_mutations(&self) -> Result<Vec<PendingMutation>, StageError> {
        let loaded = self.load_cached()?;
        let mut pending: BTreeMap<String, PendingMutation> = BTreeMap::new();
        for entry in &loaded.active {
            match &entry.event {
                JournalEvent::MutationIntent {
                    scope,
                    params_hash,
                    run_id,
                    stage,
                    mode,
                } => {
                    pending.insert(
                        scope.ledger_key(),
                        PendingMutation {
                            scope: scope.clone(),
                            op_id: entry.op_id.clone(),
                            params_hash: params_hash.clone(),
                            run_id: run_id.clone(),
                            stage: stage.clone(),
                            mode: *mode,
                            created_at_unix: entry.ts_unix,
                        },
                    );
                }
                JournalEvent::MutationLinked {
                    scope,
                    run_id,
                    stage,
                    mode,
                } => {
                    if let Some(item) = pending.get_mut(&scope.ledger_key()) {
                        item.run_id = Some(run_id.clone());
                        if stage.is_some() {
                            item.stage = stage.clone();
                        }
                        if mode.is_some() {
                            item.mode = *mode;
                        }
                    }
                }
                JournalEvent::MutationOutcome { scope, .. } => {
                    pending.remove(&scope.ledger_key());
                }
                _ => {}
            }
        }
        Ok(pending.into_values().collect())
    }

    pub fn committed_idempotency_records(
        &self,
    ) -> Result<Vec<IdempotencyRecord<Value>>, StageError> {
        let loaded = self.load_cached()?;
        let mut records: BTreeMap<String, IdempotencyRecord<Value>> = BTreeMap::new();
        if let Some(snapshot) = &loaded.snapshot {
            for (key, item) in &snapshot.idempotency {
                if let Some(outcome) = &item.record.committed {
                    records.insert(
                        key.clone(),
                        IdempotencyRecord {
                            schema_version: IDEMPOTENCY_SCHEMA_VERSION,
                            scope: item.record.scope.clone(),
                            op_id: item.record.op_id.clone(),
                            kind: item.record.kind.clone(),
                            params_hash: item.record.params_hash.clone(),
                            completed_at_unix: item.updated_at_unix,
                            outcome: outcome.clone(),
                        },
                    );
                }
            }
        }
        let active = collect_idempotency(&loaded.active);
        for (key, (record, updated_at_unix)) in active {
            if let Some(outcome) = record.committed {
                records.insert(
                    key,
                    IdempotencyRecord {
                        schema_version: IDEMPOTENCY_SCHEMA_VERSION,
                        scope: record.scope,
                        op_id: record.op_id,
                        kind: record.kind,
                        params_hash: record.params_hash,
                        completed_at_unix: updated_at_unix,
                        outcome,
                    },
                );
            }
        }
        Ok(records.into_values().collect())
    }

    pub fn read_all(&self) -> Result<Vec<JournalEntry>, StageError> {
        Ok(self.load_cached()?.active)
    }

    pub fn snapshot(&self) -> Result<Option<JournalSnapshot>, StageError> {
        Ok(self.load_cached()?.snapshot)
    }

    pub fn run_records(&self) -> Result<BTreeMap<String, JournalRunRecord>, StageError> {
        let loaded = self.load_cached()?;
        let mut records = loaded
            .snapshot
            .as_ref()
            .map(|snapshot| snapshot.runs.clone())
            .unwrap_or_default();
        let active = collect_run_records(&loaded.active);
        for (run_id, record) in active {
            let replace = records
                .get(&run_id)
                .map(|existing| record.updated_at_unix >= existing.updated_at_unix)
                .unwrap_or(true);
            if replace {
                records.insert(run_id, record);
            }
        }
        Ok(records)
    }

    pub fn run_record(&self, run_id: &str) -> Result<Option<JournalRunRecord>, StageError> {
        Ok(self.run_records()?.remove(run_id))
    }

    pub fn pending_operations(&self) -> Result<Vec<PendingOperation>, StageError> {
        let loaded = self.load_cached()?;
        let mut pending: Vec<PendingOperation> = Vec::new();
        let mut outcomes: BTreeSet<String> = BTreeSet::new();
        let mut completed: BTreeSet<String> = BTreeSet::new();
        for entry in &loaded.active {
            match &entry.event {
                JournalEvent::OpCreated {
                    op_kind,
                    stage,
                    run_id,
                    mode,
                    params_hash,
                    idempotency_scope,
                    ..
                } => {
                    pending.retain(|op| op.op_id != entry.op_id);
                    pending.push(PendingOperation {
                        op_id: entry.op_id.clone(),
                        op_kind: op_kind.clone(),
                        stage: stage.clone(),
                        run_id: run_id.clone(),
                        mode: *mode,
                        params_hash: params_hash.clone(),
                        idempotency_scope: idempotency_scope.clone(),
                        last_phase: String::from("created"),
                        last_transition: None,
                        created_at_unix: entry.ts_unix,
                    });
                }
                JournalEvent::Phase { phase } => {
                    if let Some(op) = pending.iter_mut().find(|op| op.op_id == entry.op_id) {
                        op.last_phase = phase.clone();
                    }
                }
                JournalEvent::Transition {
                    from,
                    to,
                    event,
                    epoch,
                    ..
                } => {
                    if let Some(op) = pending.iter_mut().find(|op| op.op_id == entry.op_id) {
                        op.last_transition = Some((*from, *to, *event, *epoch));
                    }
                }
                JournalEvent::Header { .. }
                | JournalEvent::OutcomePending { .. }
                | JournalEvent::MutationIntent { .. }
                | JournalEvent::MutationLinked { .. }
                | JournalEvent::MutationOutcome { .. } => {}
                JournalEvent::OutcomeCommitted { .. } | JournalEvent::OutcomeFailed { .. } => {
                    outcomes.insert(entry.op_id.clone());
                }
                JournalEvent::OpCompleted { .. } => {
                    completed.insert(entry.op_id.clone());
                }
            }
        }
        pending.retain(|op| !(outcomes.contains(&op.op_id) && completed.contains(&op.op_id)));
        Ok(pending)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdempotencyRecord<T> {
    pub schema_version: u32,
    pub scope: IdempotencyScope,
    pub op_id: String,
    pub kind: String,
    pub params_hash: String,
    pub completed_at_unix: u64,
    pub outcome: T,
}

#[derive(Debug, Clone)]
pub struct IdempotencyLedger {
    path: PathBuf,
}

impl IdempotencyLedger {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn materialize_from_journal(&self, journal: &Journal) -> Result<(), StageError> {
        let records = journal.committed_idempotency_records()?;
        let mut map = BTreeMap::new();
        for record in records {
            let value = serde_json::to_value(&record)
                .map_err(|error| journal_error(format!("serialize idempotency record: {error}")))?;
            map.insert(record.scope.ledger_key(), value);
        }
        self.write_map(&map)?;
        durable::observe(
            "idempotency.view.materialize",
            DurableWriteClass::DerivedView,
        )
        .map_err(|error| {
            durable::tag_error(
                journal_error(format!("materialize idempotency view: {error}")),
                "idempotency.view.materialize",
                DurableWriteClass::DerivedView,
            )
        })?;
        Ok(())
    }

    fn write_map(&self, map: &BTreeMap<String, Value>) -> Result<(), StageError> {
        let mut text = serde_json::to_string_pretty(map)
            .map_err(|error| journal_error(format!("render idempotency ledger: {error}")))?;
        text.push('\n');
        store::write_derived_view(&self.path, text.as_bytes(), 0o600)?;
        durable::observe("idempotency.view.write", DurableWriteClass::DerivedView).map_err(
            |error| {
                durable::tag_error(
                    journal_error(format!("write idempotency view: {error}")),
                    "idempotency.view.write",
                    DurableWriteClass::DerivedView,
                )
            },
        )?;
        Ok(())
    }
}

/// Functions in this module that own durable writes and emit exactly one observation per write.
#[doc(hidden)]
pub const DURABLE_PRIMITIVES: &[&str] = &[
    "repair_journal_tail_inner",
    "ensure_journal_generation_unlocked",
    "append_synced_unlocked",
    "append",
    "sync",
    "compact_loaded_unlocked",
    "materialize_from_journal",
    "write_map",
];
