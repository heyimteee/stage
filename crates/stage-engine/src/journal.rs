use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, ResidualState, StageError};
use stage_core::lifecycle::{LifecycleEvent, StageRuntime, StageState};
use stage_core::mode::ModeId;
use stage_core::store;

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
        params_hash: String,
        #[serde(default)]
        idempotency_key: Option<String>,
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
    pub idempotency_key: Option<String>,
    pub last_phase: String,
    pub last_transition: Option<(StageState, StageState, LifecycleEvent, u64)>,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalIdempotencyRecord {
    pub key: String,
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
    pub params_hash: String,
    pub idempotency_key: Option<String>,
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

struct LoadedJournal {
    snapshot: Option<JournalSnapshot>,
    active: Vec<JournalEntry>,
}

fn journal_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Report, message)
}

#[derive(Default)]
struct IdempotencyAccum {
    key: String,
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
    fn into_record(self) -> (JournalIdempotencyRecord, u64) {
        (
            JournalIdempotencyRecord {
                key: self.key,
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
    let mut created: BTreeMap<String, (String, String, String, String)> = BTreeMap::new();
    let mut records: BTreeMap<String, IdempotencyAccum> = BTreeMap::new();
    for entry in entries {
        match &entry.event {
            JournalEvent::OpCreated {
                op_kind,
                run_id,
                params_hash,
                idempotency_key: Some(key),
                ..
            } => {
                created.insert(
                    entry.op_id.clone(),
                    (
                        key.clone(),
                        op_kind.clone(),
                        params_hash.clone(),
                        run_id.clone(),
                    ),
                );
                records
                    .entry(key.clone())
                    .and_modify(|item| {
                        item.updated_at_unix = item.updated_at_unix.max(entry.ts_unix)
                    })
                    .or_insert_with(|| IdempotencyAccum {
                        key: key.clone(),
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
                if let Some((key, _, _, _)) = created.get(&entry.op_id) {
                    if let Some(item) = records.get_mut(key) {
                        item.pending = Some(outcome.clone());
                        item.updated_at_unix = item.updated_at_unix.max(entry.ts_unix);
                    }
                }
            }
            JournalEvent::OutcomeCommitted { outcome, .. } => {
                if let Some((key, _, _, _)) = created.get(&entry.op_id) {
                    if let Some(item) = records.get_mut(key) {
                        item.committed = Some(outcome.clone());
                        item.updated_at_unix = item.updated_at_unix.max(entry.ts_unix);
                    }
                }
            }
            JournalEvent::OutcomeFailed { error, .. } => {
                if let Some((key, _, _, _)) = created.get(&entry.op_id) {
                    if let Some(item) = records.get_mut(key) {
                        item.failed = Some(serde_json::to_value(error).unwrap_or(Value::Null));
                        item.updated_at_unix = item.updated_at_unix.max(entry.ts_unix);
                    }
                }
            }
            JournalEvent::Header { .. }
            | JournalEvent::OpCreated {
                idempotency_key: None,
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
            params_hash,
            idempotency_key,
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
                    params_hash: params_hash.clone(),
                    idempotency_key: idempotency_key.clone(),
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
    crate::durable::observe("journal.tail_repair");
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
        let capped =
            crate::line_reader::read_capped_line(&mut reader, MAX_JOURNAL_LINE_BYTES, &mut line)
                .map_err(|error| journal_error(format!("read journal: {error}")))?;
        let complete_line = match capped {
            crate::line_reader::CappedLine::Eof => break,
            crate::line_reader::CappedLine::TooLong => {
                return Err(journal_error(format!(
                    "journal line {} exceeds {MAX_JOURNAL_LINE_BYTES} bytes",
                    line_number + 1
                )))
            }
            crate::line_reader::CappedLine::Line => line.last() == Some(&b'\n'),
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
pub struct Journal {
    path: PathBuf,
    limits: JournalLimits,
}

impl Journal {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::with_limits(path, JournalLimits::default())
    }

    pub fn with_limits(path: impl Into<PathBuf>, limits: JournalLimits) -> Self {
        Self {
            path: path.into(),
            limits,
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

    fn load(&self) -> Result<LoadedJournal, StageError> {
        let snapshot = read_snapshot(&self.snapshot_path())?;
        let raw = read_journal_raw(&self.path)?;
        match snapshot {
            Some(snapshot) if raw.generation < snapshot.generation => Ok(LoadedJournal {
                active: snapshot.retained_entries.clone(),
                snapshot: Some(snapshot),
            }),
            Some(snapshot) if raw.generation == snapshot.generation => Ok(LoadedJournal {
                snapshot: Some(snapshot),
                active: raw.entries,
            }),
            Some(snapshot) => Err(journal_error(format!(
                "journal generation {} exceeds snapshot generation {}",
                raw.generation, snapshot.generation
            ))),
            None => Ok(LoadedJournal {
                snapshot: None,
                active: raw.entries,
            }),
        }
    }

    fn ensure_journal_generation(&self) -> Result<(), StageError> {
        let Some(snapshot) = read_snapshot(&self.snapshot_path())? else {
            repair_journal_tail(&self.path)?;
            return Ok(());
        };
        let raw = read_journal_raw(&self.path)?;
        if raw.generation == snapshot.generation {
            return Ok(());
        }
        if raw.generation > snapshot.generation {
            return Err(journal_error(format!(
                "journal generation {} exceeds snapshot generation {}",
                raw.generation, snapshot.generation
            )));
        }
        let text = encode_journal(snapshot.generation, &snapshot.retained_entries)?;
        store::write_atomic(&self.path, text.as_bytes(), 0o600)?;
        crate::durable::observe("journal.generation_repair");
        Ok(())
    }

    pub fn append(&self, entry: &JournalEntry) -> Result<(), StageError> {
        self.ensure_journal_generation()?;
        let mut line = serde_json::to_string(entry)
            .map_err(|error| journal_error(format!("serialize journal entry: {error}")))?;
        line.push('\n');
        if line.len() > MAX_JOURNAL_LINE_BYTES {
            return Err(journal_error(format!(
                "journal entry exceeds {MAX_JOURNAL_LINE_BYTES} bytes"
            )));
        }
        store::append_bytes(&self.path, line.as_bytes(), 0o600)
    }

    pub fn sync(&self) -> Result<(), StageError> {
        store::sync_file(&self.path)
    }

    pub fn append_synced(&self, entry: &JournalEntry) -> Result<(), StageError> {
        self.append(entry)?;
        self.sync()?;
        let kind = match &entry.event {
            JournalEvent::Header { .. } => String::from("header"),
            JournalEvent::OpCreated { .. } => String::from("op_created"),
            JournalEvent::Phase { phase } => format!("phase.{phase}"),
            JournalEvent::Transition { event, .. } => format!("transition.{}", event.as_str()),
            JournalEvent::OutcomePending { .. } => String::from("outcome_pending"),
            JournalEvent::OutcomeCommitted { .. } => String::from("outcome_committed"),
            JournalEvent::OutcomeFailed { .. } => String::from("outcome_failed"),
            JournalEvent::OpCompleted { .. } => String::from("op_completed"),
        };
        crate::durable::observe(&format!("journal.append_synced.{kind}"));
        self.maybe_compact(entry.ts_unix)
    }

    fn maybe_compact(&self, now_unix: u64) -> Result<(), StageError> {
        let loaded = self.load()?;
        let file_len = fs::metadata(&self.path).map(|meta| meta.len()).unwrap_or(0);
        if loaded.active.len() <= self.limits.max_entries && file_len <= self.limits.max_bytes {
            return Ok(());
        }
        self.compact_loaded(loaded, now_unix)
    }

    /// Compact terminal operations into the journal snapshot and rewrite the active journal.
    /// Idempotency records and latest stage runtimes are retained in the bounded snapshot.
    pub fn compact(&self, now_unix: u64) -> Result<(), StageError> {
        let loaded = self.load()?;
        self.compact_loaded(loaded, now_unix)
    }

    fn compact_loaded(&self, loaded: LoadedJournal, now_unix: u64) -> Result<(), StageError> {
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
            if matches!(entry.event, JournalEvent::OpCompleted { .. }) {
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
        store::write_atomic(&self.snapshot_path(), snapshot_text.as_bytes(), 0o600)?;
        crate::durable::observe("journal.compact_snapshot_published");
        let journal_text = encode_journal(generation, &retained_entries)?;
        store::write_atomic(&self.path, journal_text.as_bytes(), 0o600)?;
        crate::durable::observe("journal.compact_journal_published");
        Ok(())
    }

    pub fn replay_stage(
        &self,
        stage: &str,
        _now_unix: u64,
    ) -> Result<Option<StageRuntime>, StageError> {
        let loaded = self.load()?;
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
        let loaded = self.load()?;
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
        let loaded = self.load()?;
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
        key: &str,
    ) -> Result<Option<JournalIdempotencyRecord>, StageError> {
        let loaded = self.load()?;
        let active = collect_idempotency(&loaded.active);
        if let Some((record, _)) = active.get(key) {
            return Ok(Some(record.clone()));
        }
        Ok(loaded
            .snapshot
            .and_then(|snapshot| snapshot.idempotency.get(key).cloned())
            .map(|item| item.record))
    }

    pub fn committed_idempotency_records(
        &self,
    ) -> Result<Vec<IdempotencyRecord<Value>>, StageError> {
        let loaded = self.load()?;
        let mut records: BTreeMap<String, IdempotencyRecord<Value>> = BTreeMap::new();
        if let Some(snapshot) = &loaded.snapshot {
            for (key, item) in &snapshot.idempotency {
                if let Some(outcome) = &item.record.committed {
                    records.insert(
                        key.clone(),
                        IdempotencyRecord {
                            schema_version: IDEMPOTENCY_SCHEMA_VERSION,
                            key: key.clone(),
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
                    key.clone(),
                    IdempotencyRecord {
                        schema_version: IDEMPOTENCY_SCHEMA_VERSION,
                        key,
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
        Ok(self.load()?.active)
    }

    pub fn snapshot(&self) -> Result<Option<JournalSnapshot>, StageError> {
        read_snapshot(&self.snapshot_path())
    }

    pub fn run_records(&self) -> Result<BTreeMap<String, JournalRunRecord>, StageError> {
        let loaded = self.load()?;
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
        let loaded = self.load()?;
        let mut pending: Vec<PendingOperation> = Vec::new();
        for entry in &loaded.active {
            match &entry.event {
                JournalEvent::OpCreated {
                    op_kind,
                    stage,
                    run_id,
                    mode,
                    params_hash,
                    idempotency_key,
                } => {
                    pending.retain(|op| op.op_id != entry.op_id);
                    pending.push(PendingOperation {
                        op_id: entry.op_id.clone(),
                        op_kind: op_kind.clone(),
                        stage: stage.clone(),
                        run_id: run_id.clone(),
                        mode: *mode,
                        params_hash: params_hash.clone(),
                        idempotency_key: idempotency_key.clone(),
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
                JournalEvent::Header { .. } | JournalEvent::OutcomePending { .. } => {}
                JournalEvent::OutcomeCommitted { .. }
                | JournalEvent::OutcomeFailed { .. }
                | JournalEvent::OpCompleted { .. } => {
                    pending.retain(|op| op.op_id != entry.op_id);
                }
            }
        }
        Ok(pending)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdempotencyRecord<T> {
    pub schema_version: u32,
    pub key: String,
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
            map.insert(record.key.clone(), value);
        }
        self.write_map(&map)?;
        crate::durable::observe("idempotency.view.materialize");
        Ok(())
    }

    fn write_map(&self, map: &BTreeMap<String, Value>) -> Result<(), StageError> {
        let mut text = serde_json::to_string_pretty(map)
            .map_err(|error| journal_error(format!("render idempotency ledger: {error}")))?;
        text.push('\n');
        store::write_atomic(&self.path, text.as_bytes(), 0o600)
    }
}
