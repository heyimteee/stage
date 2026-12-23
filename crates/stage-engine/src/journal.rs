use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::lifecycle::{LifecycleEvent, StageRuntime, StageState};
use stage_core::mode::ModeId;

pub const JOURNAL_SCHEMA_VERSION: u32 = 1;
pub const IDEMPOTENCY_SCHEMA_VERSION: u32 = 1;
pub const MAX_JOURNAL_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JournalEvent {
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

#[derive(Debug, Clone, PartialEq)]
pub struct JournalIdempotencyRecord {
    pub key: String,
    pub op_id: String,
    pub kind: String,
    pub params_hash: String,
    pub run_id: String,
    pub pending: Option<Value>,
    pub committed: Option<Value>,
}

fn journal_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Report, message)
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
        .map_err(|error| journal_error(format!("sync repaired journal: {error}")))
}

enum CappedLine {
    Eof,
    Line,
    TooLong,
}

fn read_capped_line(
    reader: &mut impl BufRead,
    max_bytes: usize,
    output: &mut Vec<u8>,
) -> std::io::Result<CappedLine> {
    output.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if output.is_empty() {
                CappedLine::Eof
            } else {
                CappedLine::Line
            });
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        if output.len().saturating_add(take) > max_bytes {
            return Ok(CappedLine::TooLong);
        }
        output.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(CappedLine::Line);
        }
    }
}

fn for_each_journal_entry(
    path: &Path,
    mut handle: impl FnMut(JournalEntry) -> Result<(), StageError>,
) -> Result<(), StageError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(journal_error(format!("read journal: {error}"))),
    };
    let mut reader = BufReader::new(file);
    let mut line_number = 0usize;
    let mut pending_error: Option<StageError> = None;
    loop {
        let mut line = Vec::new();
        let capped = read_capped_line(&mut reader, MAX_JOURNAL_LINE_BYTES, &mut line)
            .map_err(|error| journal_error(format!("read journal: {error}")))?;
        match capped {
            CappedLine::Eof => break,
            CappedLine::TooLong => {
                return Err(journal_error(format!(
                    "journal line {} exceeds {MAX_JOURNAL_LINE_BYTES} bytes",
                    line_number + 1
                )))
            }
            CappedLine::Line => {}
        }
        line_number += 1;
        let text = match String::from_utf8(line) {
            Ok(text) => text,
            Err(_) => {
                if pending_error.is_none() {
                    pending_error = Some(journal_error(format!(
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
                if let Some(error) = pending_error.take() {
                    return Err(error);
                }
                if entry.schema_version != JOURNAL_SCHEMA_VERSION {
                    return Err(journal_error(format!(
                        "journal line {line_number} has unsupported schema version {}",
                        entry.schema_version
                    )));
                }
                handle(entry)?;
            }
            Err(error) => {
                if pending_error.is_none() {
                    pending_error = Some(journal_error(format!(
                        "journal line {line_number}: {error}"
                    )));
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Journal {
    path: PathBuf,
}

impl Journal {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, entry: &JournalEntry) -> Result<(), StageError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|error| journal_error(format!("create journal directory: {error}")))?;
            }
        }
        repair_journal_tail(&self.path)?;
        let mut line = serde_json::to_string(entry)
            .map_err(|error| journal_error(format!("serialize journal entry: {error}")))?;
        line.push('\n');
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&self.path)
            .map_err(|error| journal_error(format!("open journal: {error}")))?;
        file.write_all(line.as_bytes())
            .map_err(|error| journal_error(format!("append journal: {error}")))?;
        Ok(())
    }

    pub fn sync(&self) -> Result<(), StageError> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|error| journal_error(format!("open journal for sync: {error}")))?;
        file.sync_all()
            .map_err(|error| journal_error(format!("sync journal: {error}")))
    }

    pub fn append_synced(&self, entry: &JournalEntry) -> Result<(), StageError> {
        self.append(entry)?;
        self.sync()?;
        let kind = match &entry.event {
            JournalEvent::OpCreated { .. } => String::from("op_created"),
            JournalEvent::Phase { phase } => format!("phase.{phase}"),
            JournalEvent::Transition { event, .. } => format!("transition.{}", event.as_str()),
            JournalEvent::OutcomePending { .. } => String::from("outcome_pending"),
            JournalEvent::OutcomeCommitted { .. } => String::from("outcome_committed"),
            JournalEvent::OpCompleted { .. } => String::from("op_completed"),
        };
        crate::durable::observe(&format!("journal.append_synced.{kind}"));
        Ok(())
    }

    pub fn replay_stage(
        &self,
        stage: &str,
        _now_unix: u64,
    ) -> Result<Option<StageRuntime>, StageError> {
        let mut op_stages: BTreeMap<String, String> = BTreeMap::new();
        let mut latest: Option<StageRuntime> = None;
        for_each_journal_entry(&self.path, |entry| {
            match &entry.event {
                JournalEvent::OpCreated { stage, .. } => {
                    op_stages.insert(entry.op_id.clone(), stage.clone());
                }
                JournalEvent::Transition {
                    to, epoch, runtime, ..
                } => {
                    let entry_stage = runtime
                        .as_ref()
                        .map(|value| value.stage.clone())
                        .or_else(|| op_stages.get(&entry.op_id).cloned());
                    if entry_stage.as_deref() != Some(stage) {
                        return Ok(());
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
                            StageState::Idle | StageState::Down | StageState::Failed => None,
                            _ => Some(entry.op_id.clone()),
                        };
                        next.updated_at_unix = entry.ts_unix;
                        latest = Some(next);
                    }
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(latest)
    }

    pub fn known_stages(&self) -> Result<Vec<String>, StageError> {
        let mut stages = std::collections::BTreeSet::new();
        for_each_journal_entry(&self.path, |entry| {
            if let JournalEvent::OpCreated { stage, .. } = entry.event {
                stages.insert(stage);
            }
            Ok(())
        })?;
        Ok(stages.into_iter().collect())
    }

    pub fn pending_outcome(&self, op_id: &str) -> Result<Option<Value>, StageError> {
        let mut pending = None;
        for_each_journal_entry(&self.path, |entry| {
            if entry.op_id == op_id {
                if let JournalEvent::OutcomePending { outcome } = &entry.event {
                    pending = Some(outcome.clone());
                }
            }
            Ok(())
        })?;
        Ok(pending)
    }

    pub fn idempotency_record(
        &self,
        key: &str,
    ) -> Result<Option<JournalIdempotencyRecord>, StageError> {
        let mut created: BTreeMap<String, (String, String, String, String)> = BTreeMap::new();
        let mut target_op: Option<String> = None;
        let mut pending: Option<Value> = None;
        let mut committed: Option<Value> = None;
        for_each_journal_entry(&self.path, |entry| {
            match &entry.event {
                JournalEvent::OpCreated {
                    op_kind,
                    run_id,
                    params_hash,
                    idempotency_key: Some(entry_key),
                    ..
                } => {
                    created.insert(
                        entry.op_id.clone(),
                        (
                            entry_key.clone(),
                            op_kind.clone(),
                            params_hash.clone(),
                            run_id.clone(),
                        ),
                    );
                    if entry_key == key {
                        target_op = Some(entry.op_id.clone());
                    }
                }
                JournalEvent::OutcomePending { outcome }
                    if target_op.as_deref() == Some(entry.op_id.as_str()) =>
                {
                    pending = Some(outcome.clone());
                }
                JournalEvent::OutcomeCommitted { outcome }
                    if target_op.as_deref() == Some(entry.op_id.as_str()) =>
                {
                    committed = Some(outcome.clone());
                }
                _ => {}
            }
            Ok(())
        })?;
        let Some(op_id) = target_op else {
            return Ok(None);
        };
        let Some((entry_key, kind, params_hash, run_id)) = created.get(&op_id).cloned() else {
            return Ok(None);
        };
        Ok(Some(JournalIdempotencyRecord {
            key: entry_key,
            op_id,
            kind,
            params_hash,
            run_id,
            pending,
            committed,
        }))
    }

    pub fn committed_idempotency_records(
        &self,
    ) -> Result<Vec<IdempotencyRecord<Value>>, StageError> {
        let mut created: BTreeMap<String, (String, String, String, String, String)> =
            BTreeMap::new();
        let mut records: BTreeMap<String, IdempotencyRecord<Value>> = BTreeMap::new();
        for_each_journal_entry(&self.path, |entry| {
            match entry.event {
                JournalEvent::OpCreated {
                    op_kind,
                    stage,
                    run_id,
                    params_hash,
                    idempotency_key: Some(key),
                    ..
                } => {
                    created.insert(entry.op_id, (key, op_kind, params_hash, run_id, stage));
                }
                JournalEvent::OutcomeCommitted { outcome } => {
                    let Some((key, kind, params_hash, _run_id, _stage)) =
                        created.get(&entry.op_id).cloned()
                    else {
                        return Ok(());
                    };
                    records.insert(
                        key.clone(),
                        IdempotencyRecord {
                            schema_version: IDEMPOTENCY_SCHEMA_VERSION,
                            key,
                            op_id: entry.op_id.clone(),
                            kind,
                            params_hash,
                            completed_at_unix: entry.ts_unix,
                            outcome,
                        },
                    );
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(records.into_values().collect())
    }

    pub fn read_all(&self) -> Result<Vec<JournalEntry>, StageError> {
        let mut entries = Vec::new();
        for_each_journal_entry(&self.path, |entry| {
            entries.push(entry);
            Ok(())
        })?;
        Ok(entries)
    }

    pub fn pending_operations(&self) -> Result<Vec<PendingOperation>, StageError> {
        let mut pending: Vec<PendingOperation> = Vec::new();
        for_each_journal_entry(&self.path, |entry| {
            match entry.event {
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
                        op_id: entry.op_id,
                        op_kind,
                        stage,
                        run_id,
                        mode,
                        params_hash,
                        idempotency_key,
                        last_phase: String::from("created"),
                        last_transition: None,
                        created_at_unix: entry.ts_unix,
                    });
                }
                JournalEvent::Phase { phase } => {
                    if let Some(op) = pending.iter_mut().find(|op| op.op_id == entry.op_id) {
                        op.last_phase = phase;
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
                        op.last_transition = Some((from, to, event, epoch));
                    }
                }
                JournalEvent::OutcomePending { .. } => {}
                JournalEvent::OutcomeCommitted { .. } | JournalEvent::OpCompleted { .. } => {
                    pending.retain(|op| op.op_id != entry.op_id);
                }
            }
            Ok(())
        })?;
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

    fn read_map(&self) -> Result<BTreeMap<String, Value>, StageError> {
        const MAX_IDEMPOTENCY_LEDGER_BYTES: u64 = 16 * 1024 * 1024;
        if let Ok(metadata) = fs::metadata(&self.path) {
            if metadata.len() > MAX_IDEMPOTENCY_LEDGER_BYTES {
                return Err(journal_error(format!(
                    "idempotency ledger exceeds {MAX_IDEMPOTENCY_LEDGER_BYTES} bytes"
                )));
            }
        }
        match fs::read_to_string(&self.path) {
            Ok(text) => serde_json::from_str(&text).map_err(|error| {
                StageError::new(
                    ErrorCode::DaemonStateStale,
                    Phase::Preflight,
                    format!("idempotency ledger is corrupt: {error}"),
                )
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(error) => Err(journal_error(format!("read idempotency ledger: {error}"))),
        }
    }

    pub fn lookup<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<IdempotencyRecord<T>>, StageError> {
        let map = self.read_map()?;
        let Some(value) = map.get(key) else {
            return Ok(None);
        };
        serde_json::from_value::<IdempotencyRecord<T>>(value.clone())
            .map(Some)
            .map_err(|error| {
                StageError::new(
                    ErrorCode::DaemonStateStale,
                    Phase::Preflight,
                    format!("idempotency record for key is corrupt: {error}"),
                )
            })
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
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| {
                    journal_error(format!("create idempotency directory: {error}"))
                })?;
            }
        }
        let mut text = serde_json::to_string_pretty(map)
            .map_err(|error| journal_error(format!("render idempotency ledger: {error}")))?;
        text.push('\n');
        let tmp = self
            .path
            .with_file_name(format!(".idempotency.tmp-{}", std::process::id()));
        {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&tmp)
                .map_err(|error| journal_error(format!("create idempotency temp: {error}")))?;
            file.write_all(text.as_bytes())
                .map_err(|error| journal_error(format!("write idempotency ledger: {error}")))?;
            file.sync_all()
                .map_err(|error| journal_error(format!("sync idempotency ledger: {error}")))?;
        }
        if let Err(error) = fs::rename(&tmp, &self.path) {
            if let Err(cleanup_error) = fs::remove_file(&tmp) {
                if cleanup_error.kind() != std::io::ErrorKind::NotFound {
                    return Err(journal_error(format!(
                        "publish idempotency ledger: {error}; clean temp: {cleanup_error}"
                    )));
                }
            }
            return Err(journal_error(format!(
                "publish idempotency ledger: {error}"
            )));
        }
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let dir = fs::File::open(parent).map_err(|error| {
                    journal_error(format!("open idempotency directory for sync: {error}"))
                })?;
                dir.sync_all().map_err(|error| {
                    journal_error(format!("sync idempotency directory: {error}"))
                })?;
            }
        }
        Ok(())
    }

    pub fn record<T: Serialize>(
        &self,
        key: &str,
        op_id: &str,
        kind: &str,
        params_hash: &str,
        now_unix: u64,
        outcome: &T,
    ) -> Result<(), StageError> {
        let mut map = self.read_map()?;
        let record = IdempotencyRecord {
            schema_version: IDEMPOTENCY_SCHEMA_VERSION,
            key: key.to_owned(),
            op_id: op_id.to_owned(),
            kind: kind.to_owned(),
            params_hash: params_hash.to_owned(),
            completed_at_unix: now_unix,
            outcome,
        };
        let value = serde_json::to_value(&record)
            .map_err(|error| journal_error(format!("serialize idempotency record: {error}")))?;
        map.insert(key.to_owned(), value);
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| {
                    journal_error(format!("create idempotency directory: {error}"))
                })?;
            }
        }
        let mut text = serde_json::to_string_pretty(&map)
            .map_err(|error| journal_error(format!("render idempotency ledger: {error}")))?;
        text.push('\n');
        let tmp = self.path.with_file_name(format!(
            ".idempotency.tmp-{}-{}",
            std::process::id(),
            now_unix
        ));
        {
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&tmp)
                .map_err(|error| journal_error(format!("create idempotency temp: {error}")))?;
            file.write_all(text.as_bytes())
                .map_err(|error| journal_error(format!("write idempotency ledger: {error}")))?;
            file.sync_all()
                .map_err(|error| journal_error(format!("sync idempotency ledger: {error}")))?;
        }
        if let Err(error) = fs::rename(&tmp, &self.path) {
            if let Err(cleanup_error) = fs::remove_file(&tmp) {
                if cleanup_error.kind() != std::io::ErrorKind::NotFound {
                    return Err(journal_error(format!(
                        "publish idempotency ledger: {error}; clean temp: {cleanup_error}"
                    )));
                }
            }
            return Err(journal_error(format!(
                "publish idempotency ledger: {error}"
            )));
        }
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let dir = fs::File::open(parent).map_err(|error| {
                    journal_error(format!("open idempotency directory for sync: {error}"))
                })?;
                dir.sync_all().map_err(|error| {
                    journal_error(format!("sync idempotency directory: {error}"))
                })?;
            }
        }
        Ok(())
    }
}
