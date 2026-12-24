//! Durable approval queue storage with WAL, validated snapshots and bounded startup replay.
#![allow(clippy::result_large_err)]

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, StageError};

use crate::store;

pub const APPROVAL_STORE_SCHEMA_VERSION: u32 = 1;
pub const APPROVAL_WAL_SCHEMA_VERSION: u32 = 1;
pub const MAX_APPROVAL_RECORDS: usize = 4096;
pub const MAX_APPROVAL_WAL_LINES: usize = 1024;
pub const MAX_APPROVAL_WAL_BYTES: u64 = 1024 * 1024;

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

#[derive(Debug, Serialize, Deserialize)]
struct ApprovalWalEntry {
    schema_version: u32,
    record: ApprovalRecord,
}

pub fn approvals_path(state_root: &Path) -> PathBuf {
    state_root.join("approvals-daemon.json")
}

pub fn approvals_wal_path(state_root: &Path) -> PathBuf {
    state_root.join("approvals-daemon.wal")
}

fn approval_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Report, message)
}

fn validate_approval_record(record: &ApprovalRecord) -> Result<(), StageError> {
    if record.id.trim().is_empty()
        || record.kind.trim().is_empty()
        || record.summary.trim().is_empty()
        || record.requester.trim().is_empty()
        || record.status.trim().is_empty()
    {
        return Err(approval_error("approval store contains an invalid record"));
    }
    Ok(())
}

fn apply_approval_record(records: &mut Vec<ApprovalRecord>, record: ApprovalRecord) {
    if let Some(existing) = records.iter_mut().find(|item| item.id == record.id) {
        *existing = record;
    } else {
        records.push(record);
    }
}

pub fn load_approvals(state_root: &Path) -> Result<Vec<ApprovalRecord>, StageError> {
    let path = approvals_path(state_root);
    let mut records = Vec::new();
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let file: ApprovalStoreFile = serde_json::from_str(&text).map_err(|error| {
                approval_error(format!("parse approval store {}: {error}", path.display()))
            })?;
            if file.schema_version != APPROVAL_STORE_SCHEMA_VERSION {
                return Err(approval_error(format!(
                    "approval store {} has unsupported schema_version {}",
                    path.display(),
                    file.schema_version
                )));
            }
            if file.records.len() > MAX_APPROVAL_RECORDS {
                return Err(approval_error(format!(
                    "approval store {} exceeds bounded record limit {}",
                    path.display(),
                    MAX_APPROVAL_RECORDS
                )));
            }
            for record in file.records {
                validate_approval_record(&record)?;
                apply_approval_record(&mut records, record);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(approval_error(format!(
                "read approval store {}: {error}",
                path.display()
            )))
        }
    }
    let wal_path = approvals_wal_path(state_root);
    let wal_meta = match std::fs::metadata(&wal_path) {
        Ok(meta) => Some(meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(approval_error(format!(
                "stat approval WAL {}: {error}",
                wal_path.display()
            )))
        }
    };
    if let Some(meta) = wal_meta {
        if meta.len() > MAX_APPROVAL_WAL_BYTES {
            return Err(approval_error(format!(
                "approval WAL {} exceeds bounded replay bytes {}",
                wal_path.display(),
                MAX_APPROVAL_WAL_BYTES
            )));
        }
        let text = std::fs::read_to_string(&wal_path).map_err(|error| {
            approval_error(format!("read approval WAL {}: {error}", wal_path.display()))
        })?;
        let mut replayed = 0usize;
        for (index, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            replayed += 1;
            if replayed > MAX_APPROVAL_WAL_LINES {
                return Err(approval_error(format!(
                    "approval WAL {} exceeds bounded replay entries {}",
                    wal_path.display(),
                    MAX_APPROVAL_WAL_LINES
                )));
            }
            let entry: ApprovalWalEntry = serde_json::from_str(trimmed).map_err(|error| {
                approval_error(format!(
                    "parse approval WAL {} line {}: {error}",
                    wal_path.display(),
                    index + 1
                ))
            })?;
            if entry.schema_version != APPROVAL_WAL_SCHEMA_VERSION {
                return Err(approval_error(format!(
                    "approval WAL {} line {} has unsupported schema_version {}",
                    wal_path.display(),
                    index + 1,
                    entry.schema_version
                )));
            }
            validate_approval_record(&entry.record)?;
            if !records.iter().any(|item| item.id == entry.record.id)
                && records.len() >= MAX_APPROVAL_RECORDS
            {
                return Err(approval_error(format!(
                    "approval WAL replay exceeds bounded record limit {}",
                    MAX_APPROVAL_RECORDS
                )));
            }
            apply_approval_record(&mut records, entry.record);
        }
    }
    Ok(records)
}

pub fn append_wal(state_root: &Path, record: &ApprovalRecord) -> Result<(), StageError> {
    validate_approval_record(record)?;
    let entry = ApprovalWalEntry {
        schema_version: APPROVAL_WAL_SCHEMA_VERSION,
        record: record.clone(),
    };
    let mut line = serde_json::to_string(&entry)
        .map_err(|error| approval_error(format!("serialize approval WAL entry: {error}")))?;
    line.push('\n');
    let path = approvals_wal_path(state_root);
    store::append_bytes_private(&path, line.as_bytes(), 0o600)?;
    store::sync_file(&path)?;
    Ok(())
}

pub fn publish_snapshot(state_root: &Path, records: &[ApprovalRecord]) -> Result<(), StageError> {
    if records.len() > MAX_APPROVAL_RECORDS {
        return Err(approval_error(format!(
            "approval snapshot exceeds bounded record limit {}",
            MAX_APPROVAL_RECORDS
        )));
    }
    for record in records {
        validate_approval_record(record)?;
    }
    let value = ApprovalStoreFile {
        schema_version: APPROVAL_STORE_SCHEMA_VERSION,
        records: records.to_vec(),
    };
    let mut text = serde_json::to_string_pretty(&value)
        .map_err(|error| approval_error(format!("serialize approval store: {error}")))?;
    text.push('\n');
    store::write_atomic_private(&approvals_path(state_root), text.as_bytes(), 0o600)
}

/// Truncate the WAL atomically after a snapshot containing its records is published.
pub fn compact_wal(state_root: &Path) -> Result<(), StageError> {
    store::write_atomic_private(&approvals_wal_path(state_root), b"", 0o600)
}
