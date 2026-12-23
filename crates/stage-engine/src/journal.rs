use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::lifecycle::{LifecycleEvent, StageState};
use stage_core::mode::ModeId;

pub const JOURNAL_SCHEMA_VERSION: u32 = 1;
pub const IDEMPOTENCY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    },
    OpCompleted {
        status: String,
        #[serde(default)]
        error_code: Option<ErrorCode>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

fn journal_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Report, message)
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
        file.sync_all()
            .map_err(|error| journal_error(format!("sync journal: {error}")))?;
        Ok(())
    }

    pub fn read_all(&self) -> Result<Vec<JournalEntry>, StageError> {
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(journal_error(format!("read journal: {error}"))),
        };
        let mut entries = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: JournalEntry = serde_json::from_str(line)
                .map_err(|error| journal_error(format!("journal line {}: {error}", index + 1)))?;
            if entry.schema_version != JOURNAL_SCHEMA_VERSION {
                return Err(journal_error(format!(
                    "journal line {} has unsupported schema version {}",
                    index + 1,
                    entry.schema_version
                )));
            }
            entries.push(entry);
        }
        Ok(entries)
    }

    pub fn pending_operations(&self) -> Result<Vec<PendingOperation>, StageError> {
        let entries = self.read_all()?;
        let mut pending: Vec<PendingOperation> = Vec::new();
        for entry in entries {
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
                } => {
                    if let Some(op) = pending.iter_mut().find(|op| op.op_id == entry.op_id) {
                        op.last_transition = Some((from, to, event, epoch));
                    }
                }
                JournalEvent::OpCompleted { .. } => {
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

    fn read_map(&self) -> Result<BTreeMap<String, Value>, StageError> {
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
        Ok(())
    }
}
