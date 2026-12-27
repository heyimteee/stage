//! Evidence v2 query, pins, retention/prune and legacy read-only adapters.
//!
//! All functions accept an explicit evidence root so CLI, RPC and tests share identical
//! semantics. Legacy v1 bundles are only ever read; they are never rewritten or deleted
//! outside an explicit prune of the legacy kind.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::events_v2::{EventFilter, EventLog, EventV2};
use crate::store;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::{
    self, format_timestamp, parse_timestamp, BundleSummary, EventCategoryV2, MeasurementsDocument,
    RunResult, VerifiedBundle,
};
use stage_core::redact::Redactor;

pub const PINS_SCHEMA_VERSION: u32 = 1;
pub const RETENTION_KEEP_COMPLETED: usize = 30;
pub const RETENTION_KEEP_FAILED: usize = 10;
pub const RETENTION_MAX_AGE_SECS: u64 = 30 * 24 * 60 * 60;
pub const RETENTION_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const RETENTION_DOCTOR_BUNDLES: usize = 10;
pub const RETENTION_STAGING_GRACE_SECS: u64 = 24 * 60 * 60;

/// Evidence mutation lock file inside the evidence root.
///
/// Global acyclic lock order (docs/plan/areas/evidence-contract.md §4.4):
/// stage/lease -> journal -> evidence -> events.
/// Code holding this lock must never acquire an earlier lock, wait on daemon mutexes,
/// recursively delete `.trash`, or emit events.
pub const EVIDENCE_LOCK_FILE: &str = ".evidence.lock";
pub const OPERATOR_LOCK_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

fn unsafe_control_path_error(path: &Path, expected: &str) -> StageError {
    io_error(format!(
        "refused evidence control path '{}': expected a {expected}",
        path.display()
    ))
    .with_details(json!({"reason": "unsafe_control_path"}))
}

/// `lstat` a control directory before `NotFound` or `ensure_private_dir`. Returns `Ok(false)` when
/// absent, `Ok(true)` for a real non-symlink directory, and `unsafe_control_path` otherwise.
fn check_control_dir_nofollow(path: &Path) -> Result<bool, StageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            Err(unsafe_control_path_error(path, "non-symlink directory"))
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(format!(
            "stat evidence control directory {}: {error}",
            path.display()
        ))),
    }
}

/// `lstat` a control file before reading or writing. Returns `Ok(false)` when absent, `Ok(true)`
/// for a real non-symlink regular file, and `unsafe_control_path` otherwise.
fn check_control_file_nofollow(path: &Path) -> Result<bool, StageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            Err(unsafe_control_path_error(path, "non-symlink regular file"))
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(format!(
            "stat evidence control file {}: {error}",
            path.display()
        ))),
    }
}

/// Acquire the root-level evidence mutation lock with a bounded wait.
fn evidence_lock(root: &Path, budget: std::time::Duration) -> Result<store::LockGuard, StageError> {
    let lock_path = root.join(EVIDENCE_LOCK_FILE);
    match store::lock_exclusive_timeout(&lock_path, budget)? {
        Some(guard) => Ok(guard),
        None => Err(StageError::new(
            ErrorCode::DaemonBusy,
            Phase::Report,
            "evidence mutation lock is held by another operation",
        )
        .with_details(json!({"reason": "evidence_lock"}))),
    }
}

fn query_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::RequestInvalid, Phase::Parse, message.into())
}

fn missing_error(message: impl Into<String>) -> StageError {
    StageError::new(
        ErrorCode::ConfigBundleMissing,
        Phase::Preflight,
        message.into(),
    )
}

fn schema_error(message: impl Into<String>) -> StageError {
    StageError::new(
        ErrorCode::HarnessEvidenceSchemaInvalid,
        Phase::Report,
        message.into(),
    )
}

fn integrity_error(message: impl Into<String>) -> StageError {
    StageError::new(
        ErrorCode::HarnessEvidenceIntegrityFailed,
        Phase::Report,
        message.into(),
    )
}

fn io_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Report, message.into())
}

pub fn parse_mode_filter(text: &str) -> Result<stage_core::mode::ModeId, StageError> {
    text.trim()
        .parse::<stage_core::mode::ModeId>()
        .map_err(|_| {
            query_error(format!(
                "unknown mode '{text}' (expected shadow, twin or bare)"
            ))
        })
}

pub fn parse_result_filter(text: &str) -> Result<RunResult, StageError> {
    match text.trim() {
        "pass" => Ok(RunResult::Pass),
        "fail" => Ok(RunResult::Fail),
        "error" => Ok(RunResult::Error),
        "not_run" => Ok(RunResult::NotRun),
        "timeout" => Ok(RunResult::Timeout),
        "cancelled" => Ok(RunResult::Cancelled),
        "incomplete" => Ok(RunResult::Incomplete),
        other => Err(query_error(format!("unknown result '{other}'"))),
    }
}

pub fn parse_since(text: &str) -> Result<u64, StageError> {
    let trimmed = text.trim();
    if let Ok(value) = trimmed.parse::<u64>() {
        return Ok(value);
    }
    if let Some(stamp) = parse_timestamp(trimmed) {
        return Ok(stamp);
    }
    if let Ok(date) = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let stamp = date
            .and_hms_opt(0, 0, 0)
            .and_then(|value| value.and_utc().timestamp().try_into().ok())
            .ok_or_else(|| query_error(format!("--since date out of range '{text}'")))?;
        return Ok(stamp);
    }
    Err(query_error(format!(
        "invalid --since value '{text}' (expected unix seconds, YYYY-MM-DD or RFC3339)"
    )))
}

pub fn parse_duration_secs(text: &str) -> Result<u64, StageError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(query_error("duration is empty"));
    }
    let (digits, factor) = if let Some(rest) = trimmed.strip_suffix('s') {
        (rest, 1u64)
    } else if let Some(rest) = trimmed.strip_suffix('m') {
        (rest, 60)
    } else if let Some(rest) = trimmed.strip_suffix('h') {
        (rest, 60 * 60)
    } else if let Some(rest) = trimmed.strip_suffix('d') {
        (rest, 24 * 60 * 60)
    } else {
        // Bare --older-than N is days (CLI contract).
        (trimmed, 24 * 60 * 60)
    };
    let value = digits
        .parse::<u64>()
        .map_err(|_| query_error(format!("invalid duration '{text}'")))?;
    value
        .checked_mul(factor)
        .ok_or_else(|| query_error(format!("duration overflow '{text}'")))
}

pub fn parse_bytes(text: &str) -> Result<u64, StageError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(query_error("byte limit is empty"));
    }
    let lower = trimmed.to_ascii_lowercase();
    let (digits, factor) = if let Some(rest) = lower.strip_suffix("kib") {
        (rest, 1024u64)
    } else if let Some(rest) = lower.strip_suffix("mib") {
        (rest, 1024 * 1024)
    } else if let Some(rest) = lower.strip_suffix("gib") {
        (rest, 1024 * 1024 * 1024)
    } else if let Some(rest) = lower.strip_suffix('k') {
        (rest, 1000)
    } else if let Some(rest) = lower.strip_suffix('m') {
        (rest, 1000 * 1000)
    } else if let Some(rest) = lower.strip_suffix('g') {
        (rest, 1000 * 1000 * 1000)
    } else if let Some(rest) = lower.strip_suffix('b') {
        (rest, 1)
    } else {
        (lower.as_str(), 1)
    };
    let value = digits
        .parse::<u64>()
        .map_err(|_| query_error(format!("invalid byte size '{text}'")))?;
    value
        .checked_mul(factor)
        .ok_or_else(|| query_error(format!("byte size overflow '{text}'")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceQuery {
    pub kind: Option<String>,
    pub mode: Option<stage_core::mode::ModeId>,
    pub result: Option<RunResult>,
    pub since_unix: Option<u64>,
    pub limit: usize,
    pub cursor: Option<String>,
}

impl Default for EvidenceQuery {
    fn default() -> Self {
        Self {
            kind: None,
            mode: None,
            result: None,
            since_unix: None,
            limit: 20,
            cursor: None,
        }
    }
}

#[derive(Debug, Clone)]
struct IndexedEntry {
    key_stamp: String,
    id: String,
    value: Value,
    is_composite: bool,
}

fn hex_encode(text: &str) -> String {
    text.as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn hex_decode(text: &str) -> Option<String> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = text
        .as_bytes()
        .chunks(2)
        .map(|chunk| {
            let part = std::str::from_utf8(chunk).ok()?;
            u8::from_str_radix(part, 16).ok()
        })
        .collect();
    String::from_utf8(bytes?).ok()
}

pub fn encode_cursor(stamp: &str, id: &str) -> String {
    hex_encode(&format!("{stamp}\u{0}{id}"))
}

pub fn decode_cursor(token: &str) -> Result<(String, String), StageError> {
    let decoded = hex_decode(token)
        .ok_or_else(|| query_error(format!("invalid evidence cursor '{token}'")))?;
    let Some((stamp, id)) = decoded.split_once('\0') else {
        return Err(query_error(format!("invalid evidence cursor '{token}'")));
    };
    if stamp.is_empty() || id.is_empty() {
        return Err(query_error(format!("invalid evidence cursor '{token}'")));
    }
    Ok((stamp.to_owned(), id.to_owned()))
}

fn compact_stamp_to_rfc3339(date: &[u8], time: &[u8]) -> String {
    let digit = |bytes: &[u8], start: usize, end: usize| -> String {
        String::from_utf8_lossy(&bytes[start..end]).into_owned()
    };
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        digit(date, 0, 4),
        digit(date, 4, 6),
        digit(date, 6, 8),
        digit(time, 0, 2),
        digit(time, 2, 4),
        digit(time, 4, 6)
    )
}

fn stamp_from_compact_run_id(run_id: &str) -> String {
    // run-YYYYMMDDTHHMMSSZ-xxxxxxxx -> normalized RFC3339 sortable stamp; validate
    // bytes before slicing so arbitrary non-ASCII directory names cannot panic.
    if let Some(rest) = run_id.strip_prefix("run-") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 16
            && bytes.get(8) == Some(&b'T')
            && bytes[..8].iter().all(u8::is_ascii_digit)
            && bytes[9..15].iter().all(u8::is_ascii_digit)
        {
            return compact_stamp_to_rfc3339(&bytes[..8], &bytes[9..15]);
        }
    }
    run_id.to_owned()
}

fn legacy_stamp_from_name(name: &str) -> String {
    let bytes = name.as_bytes();
    if bytes.len() >= 15
        && bytes[8] == b'-'
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[9..15].iter().all(u8::is_ascii_digit)
    {
        compact_stamp_to_rfc3339(&bytes[..8], &bytes[9..15])
    } else {
        name.to_owned()
    }
}

fn file_size_tree(path: &Path) -> Result<u64, StageError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(io_error(format!(
                "stat evidence path {}: {error}",
                path.display()
            )))
        }
    };
    if meta.file_type().is_symlink() {
        return Err(io_error(format!(
            "evidence path {} is a symlink",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if meta.is_dir() && (mode & 0o500) != 0o500 {
            return Err(io_error(format!(
                "evidence directory {} is not readable",
                path.display()
            )));
        }
        if meta.is_file() && (mode & 0o400) == 0 {
            return Err(io_error(format!(
                "evidence file {} is not readable",
                path.display()
            )));
        }
    }
    if meta.is_file() {
        return Ok(meta.len());
    }
    if !meta.is_dir() {
        return Err(io_error(format!(
            "evidence path {} is not a regular file or directory",
            path.display()
        )));
    }
    let entries = fs::read_dir(path).map_err(|error| {
        io_error(format!(
            "read evidence directory {}: {error}",
            path.display()
        ))
    })?;
    let mut total = 0u64;
    for entry in entries {
        let entry = entry.map_err(|error| {
            io_error(format!(
                "read evidence directory {}: {error}",
                path.display()
            ))
        })?;
        total = total.saturating_add(file_size_tree(&entry.path())?);
    }
    Ok(total)
}

fn summary_value_v2(summary: &BundleSummary, root: &Path) -> Value {
    let relative = summary
        .path
        .strip_prefix(root)
        .unwrap_or(&summary.path)
        .to_string_lossy()
        .into_owned();
    json!({
        "schema_version": 2,
        "schema": "v2",
        "id": summary.run_id,
        "run_id": summary.run_id,
        "kind": "run",
        "mode": summary.mode.as_str(),
        "result": summary.result.map(|result| result.as_str()),
        "verified": summary.verified,
        "integrity": summary.integrity,
        "error": summary.error,
        "trust": summary.provenance,
        "counts": summary.summary,
        "created_at": summary.created_at,
        "path": relative,
        "bundle_dir": relative,
    })
}

fn read_optional_legacy_json(path: &Path, context: &str) -> Result<Option<Value>, StageError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(io_error(format!(
                "read {context} {}: {error}",
                path.display()
            )))
        }
    };
    let value: Value = serde_json::from_str(&text)
        .map_err(|error| schema_error(format!("invalid {context} {}: {error}", path.display())))?;
    if !value.is_object() {
        return Err(schema_error(format!(
            "{context} {} is not a JSON object",
            path.display()
        )));
    }
    Ok(Some(value))
}

fn read_legacy_verdict(path: &Path) -> Result<Option<Value>, StageError> {
    read_optional_legacy_json(path, "legacy verdict")
}

fn legacy_result(value: &Value) -> Option<&'static str> {
    if let Some(result) = value.get("result").and_then(Value::as_str) {
        return match result {
            "pass" => Some("pass"),
            "fail" => Some("fail"),
            "error" => Some("error"),
            "not_run" => Some("not_run"),
            "timeout" => Some("timeout"),
            "cancelled" => Some("cancelled"),
            "incomplete" => Some("incomplete"),
            _ => None,
        };
    }
    match value.get("rc").and_then(Value::as_i64) {
        Some(0) => Some("pass"),
        Some(_) => Some("fail"),
        None => None,
    }
}

fn legacy_summary_item(
    root: &Path,
    id: &str,
    (kind, mode): (&str, Option<&str>),
    stamp: &str,
    path: &Path,
    verdict: &Value,
    (schema, legacy): (&str, bool),
) -> Value {
    let relative = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned();
    let created_at = verdict
        .get("created_at")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mut value = json!({
        "schema_version": 2,
        "schema": schema,
        "id": id,
        "run_id": id,
        "kind": kind,
        "mode": mode,
        "result": legacy_result(verdict),
        "verified": false,
        "integrity": "not_checked",
        "legacy": legacy,
        "trust": "local",
        "counts": null,
        "created_at": created_at,
        "stamp": stamp,
        "path": relative,
        "bundle_dir": relative,
    });
    if !legacy {
        if let Some(overall) = verdict.get("overall") {
            value["overall"] = overall.clone();
        }
    }
    value
}

fn entry_is_dir(path: &Path) -> Result<bool, StageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.is_dir()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(format!(
            "stat evidence path {}: {error}",
            path.display()
        ))),
    }
}

fn entry_is_file(path: &Path) -> Result<bool, StageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.is_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(format!(
            "stat evidence path {}: {error}",
            path.display()
        ))),
    }
}

fn read_dir_if_present(path: &Path) -> Result<Option<Vec<fs::DirEntry>>, StageError> {
    match fs::read_dir(path) {
        Ok(entries) => {
            let mut out = Vec::new();
            for entry in entries {
                out.push(entry.map_err(|error| {
                    io_error(format!(
                        "read evidence directory {}: {error}",
                        path.display()
                    ))
                })?);
            }
            Ok(Some(out))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error(format!(
            "read evidence directory {}: {error}",
            path.display()
        ))),
    }
}

fn enumerate_entries(root: &Path, _now_unix: u64) -> Result<Vec<IndexedEntry>, StageError> {
    let mut entries: Vec<IndexedEntry> = Vec::new();
    // v2 bundles (lightweight metadata summaries; full verification happens on show/verify)
    for summary in evidence_v2::list_bundles(root)? {
        let key_stamp = summary
            .created_at
            .as_deref()
            .and_then(parse_timestamp)
            .map(format_timestamp)
            .unwrap_or_else(|| stamp_from_compact_run_id(&summary.run_id));
        entries.push(IndexedEntry {
            key_stamp,
            id: summary.run_id.clone(),
            value: summary_value_v2(&summary, root),
            is_composite: false,
        });
    }
    // legacy runs/<stamp>-<name>/verdict.json (skip mode directories)
    let runs_dir = root.join("runs");
    if let Some(entries_iter) = read_dir_if_present(&runs_dir)? {
        for entry in entries_iter {
            let path = entry.path();
            if !entry_is_dir(&path)? {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if matches!(name.as_str(), "shadow" | "twin" | "bare" | "matrix") {
                continue;
            }
            let verdict_path = path.join("verdict.json");
            let Some(verdict) = read_legacy_verdict(&verdict_path)? else {
                continue;
            };
            let stamp = legacy_stamp_from_name(&name);
            entries.push(IndexedEntry {
                key_stamp: stamp.clone(),
                id: name.clone(),
                value: legacy_summary_item(
                    root,
                    &name,
                    ("twin", Some("twin")),
                    &stamp,
                    &verdict_path,
                    &verdict,
                    ("v1", true),
                ),
                is_composite: false,
            });
        }
    }
    // legacy shadow/<stamp>-<name>/verdict.json
    let shadow_dir = root.join("shadow");
    if let Some(entries_iter) = read_dir_if_present(&shadow_dir)? {
        for entry in entries_iter {
            let path = entry.path();
            if !entry_is_dir(&path)? {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let verdict_path = path.join("verdict.json");
            let Some(verdict) = read_legacy_verdict(&verdict_path)? else {
                continue;
            };
            let stamp = legacy_stamp_from_name(&name);
            entries.push(IndexedEntry {
                key_stamp: stamp.clone(),
                id: name.clone(),
                value: legacy_summary_item(
                    root,
                    &name,
                    ("shadow", Some("shadow")),
                    &stamp,
                    &verdict_path,
                    &verdict,
                    ("v1", true),
                ),
                is_composite: false,
            });
        }
    }
    // legacy composite-*.json at root
    if let Some(entries_iter) = read_dir_if_present(root)? {
        for entry in entries_iter {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("composite-") || !name.ends_with(".json") {
                continue;
            }
            if !entry_is_file(&path)? {
                continue;
            }
            let Some(verdict) = read_legacy_verdict(&path)? else {
                continue;
            };
            let stem = name
                .strip_prefix("composite-")
                .and_then(|value| value.strip_suffix(".json"))
                .unwrap_or(&name);
            let stamp = legacy_stamp_from_name(stem);
            entries.push(IndexedEntry {
                key_stamp: stamp.clone(),
                id: stem.to_owned(),
                value: legacy_summary_item(
                    root,
                    stem,
                    ("composite", None),
                    &stamp,
                    &path,
                    &verdict,
                    ("v1", true),
                ),
                is_composite: true,
            });
        }
    }
    // v2 composites/composites/<id>.json
    let composites_dir = root.join("composites");
    if let Some(entries_iter) = read_dir_if_present(&composites_dir)? {
        for entry in entries_iter {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            if !entry_is_file(&path)? {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let stem = name.strip_suffix(".json").unwrap_or(&name).to_owned();
            let Some(verdict) = read_legacy_verdict(&path)? else {
                continue;
            };
            let stamp = verdict
                .get("created_at")
                .and_then(Value::as_str)
                .and_then(parse_timestamp)
                .map(format_timestamp)
                .unwrap_or_else(|| legacy_stamp_from_name(&stem));
            entries.push(IndexedEntry {
                key_stamp: stamp.clone(),
                id: stem.clone(),
                value: legacy_summary_item(
                    root,
                    &stem,
                    ("composite", None),
                    &stamp,
                    &path,
                    &verdict,
                    ("v2", false),
                ),
                is_composite: true,
            });
        }
    }
    entries.sort_by(|a, b| b.key_stamp.cmp(&a.key_stamp).then_with(|| b.id.cmp(&a.id)));
    Ok(entries)
}

fn kind_matches(kind: Option<&str>, value: &Value, is_composite: bool) -> bool {
    let Some(kind) = kind else {
        return true;
    };
    match kind {
        "all" => true,
        "run" => !is_composite,
        "composite" => is_composite,
        "twin" => value.get("mode").and_then(Value::as_str) == Some("twin"),
        "shadow" => value.get("mode").and_then(Value::as_str) == Some("shadow"),
        "bare" => value.get("mode").and_then(Value::as_str) == Some("bare"),
        _ => false,
    }
}

pub fn list_evidence(root: &Path, query: &EvidenceQuery) -> Result<Value, StageError> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    if let Some(kind) = query.kind.as_deref() {
        if ![
            "all",
            "run",
            "twin",
            "shadow",
            "bare",
            "composite",
            "legacy",
        ]
        .contains(&kind)
        {
            return Err(query_error(format!("unknown evidence kind '{kind}'")));
        }
    }
    let entries = enumerate_entries(root, now_unix)?;
    let cursor = match query.cursor.as_deref() {
        Some(token) => Some(decode_cursor(token)?),
        None => None,
    };
    let mut filtered: Vec<Value> = Vec::new();
    for entry in entries {
        if let Some(kind) = query.kind.as_deref() {
            if kind == "legacy" {
                if entry.value.get("schema").and_then(Value::as_str) != Some("v1") {
                    continue;
                }
            } else if !kind_matches(Some(kind), &entry.value, entry.is_composite) {
                continue;
            }
        }
        if let Some(mode) = query.mode {
            if entry.value.get("mode").and_then(Value::as_str) != Some(mode.as_str()) {
                continue;
            }
        }
        if let Some(result) = query.result {
            if entry.value.get("result").and_then(Value::as_str) != Some(result.as_str()) {
                continue;
            }
        }
        if let Some(since) = query.since_unix {
            let stamp = entry.value.get("created_at").and_then(Value::as_str);
            let entry_unix = stamp
                .and_then(parse_timestamp)
                .or_else(|| parse_timestamp(&entry.key_stamp))
                .or_else(|| {
                    // created_at may only be recorded for v2; legacy stamp key
                    parse_timestamp(&entry.key_stamp)
                });
            if entry_unix.is_some_and(|value| value < since) {
                continue;
            }
        }
        if let Some((cursor_stamp, cursor_id)) = &cursor {
            let key = (entry.key_stamp.as_str(), entry.id.as_str());
            let cursor_key = (cursor_stamp.as_str(), cursor_id.as_str());
            if key >= cursor_key {
                continue;
            }
        }
        filtered.push(entry.value);
    }
    let total = filtered.len();
    let v2_total = filtered
        .iter()
        .filter(|item| item.get("schema").and_then(Value::as_str) == Some("v2"))
        .count();
    let v1_total = filtered
        .iter()
        .filter(|item| item.get("schema").and_then(Value::as_str) == Some("v1"))
        .count();
    let limit = query.limit.max(1);
    let has_more = filtered.len() > limit;
    filtered.truncate(limit);
    let next_cursor = if has_more {
        filtered.last().map(|item| {
            let id = item.get("id").and_then(Value::as_str).unwrap_or("");
            let stamp = item
                .get("stamp")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    item.get("created_at")
                        .and_then(Value::as_str)
                        .and_then(parse_timestamp)
                        .map(format_timestamp)
                        .unwrap_or_else(|| stamp_from_compact_run_id(id))
                });
            encode_cursor(&stamp, id)
        })
    } else {
        None
    };
    let counts = json!({
        "total": total,
        "v2": v2_total,
        "v1": v1_total,
    });
    Ok(json!({
        "schema_version": 2,
        "runs": filtered,
        "has_more": has_more,
        "next_cursor": next_cursor,
        "counts": counts,
    }))
}

#[derive(Debug, Clone)]
pub enum ResolvedBundle {
    V2 {
        verified: Box<VerifiedBundle>,
        relative: String,
    },
    Legacy {
        id: String,
        kind: String,
        mode: Option<String>,
        verdict: Value,
        path: PathBuf,
        relative: String,
        legacy: bool,
    },
}

pub fn resolve_bundle(root: &Path, id: &str) -> Result<ResolvedBundle, StageError> {
    if id == "latest" {
        let listed = list_evidence(
            root,
            &EvidenceQuery {
                limit: 1,
                ..EvidenceQuery::default()
            },
        )?;
        let Some(first) = listed
            .get("runs")
            .and_then(Value::as_array)
            .and_then(|items| items.first())
        else {
            return Err(missing_error("no evidence bundles found"));
        };
        let Some(found_id) = first.get("id").and_then(Value::as_str) else {
            return Err(missing_error("no evidence bundles found"));
        };
        return resolve_bundle(root, found_id);
    }
    // v2 lookup first
    for mode in stage_core::mode::ModeId::ALL {
        let path = root.join("runs").join(mode.as_str()).join(id);
        if entry_is_dir(&path)? {
            let verified = evidence_v2::verify_bundle(&path)?;
            let relative = format!("runs/{}/{}", mode.as_str(), id);
            return Ok(ResolvedBundle::V2 {
                verified: Box::new(verified),
                relative,
            });
        }
    }
    // legacy twin-ish runs/<id>/verdict.json
    let legacy_runs = root.join("runs").join(id).join("verdict.json");
    if entry_is_file(&legacy_runs)? {
        let verdict = read_legacy_verdict(&legacy_runs)?
            .ok_or_else(|| schema_error(format!("legacy verdict for '{id}' is not valid JSON")))?;
        return Ok(ResolvedBundle::Legacy {
            id: id.to_owned(),
            kind: String::from("run"),
            mode: verdict
                .get("mode")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or(Some(String::from("twin"))),
            verdict,
            path: legacy_runs,
            relative: format!("runs/{id}/verdict.json"),
            legacy: true,
        });
    }
    let legacy_shadow = root.join("shadow").join(id).join("verdict.json");
    if entry_is_file(&legacy_shadow)? {
        let verdict = read_legacy_verdict(&legacy_shadow)?
            .ok_or_else(|| schema_error(format!("legacy verdict for '{id}' is not valid JSON")))?;
        return Ok(ResolvedBundle::Legacy {
            id: id.to_owned(),
            kind: String::from("shadow"),
            mode: Some(String::from("shadow")),
            verdict,
            path: legacy_shadow,
            relative: format!("shadow/{id}/verdict.json"),
            legacy: true,
        });
    }
    let legacy_composite = root.join(format!("composite-{id}.json"));
    if entry_is_file(&legacy_composite)? {
        let verdict = read_legacy_verdict(&legacy_composite)?
            .ok_or_else(|| schema_error(format!("legacy composite '{id}' is not valid JSON")))?;
        return Ok(ResolvedBundle::Legacy {
            id: id.to_owned(),
            kind: String::from("composite"),
            mode: None,
            verdict,
            path: legacy_composite,
            relative: format!("composite-{id}.json"),
            legacy: true,
        });
    }
    let v2_composite = root.join("composites").join(format!("{id}.json"));
    if entry_is_file(&v2_composite)? {
        let verdict = read_legacy_verdict(&v2_composite)?
            .ok_or_else(|| schema_error(format!("v2 composite '{id}' is not valid JSON")))?;
        return Ok(ResolvedBundle::Legacy {
            id: id.to_owned(),
            kind: String::from("composite"),
            mode: None,
            verdict,
            path: v2_composite,
            relative: format!("composites/{id}.json"),
            legacy: false,
        });
    }
    Err(missing_error(format!(
        "evidence bundle '{id}' was not found"
    )))
}

fn read_events_lines(path: &Path) -> Result<Vec<Value>, StageError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(io_error(format!(
                "read events file {}: {error}",
                path.display()
            )))
        }
    };
    let mut events = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        events.push(serde_json::from_str(trimmed).map_err(|error| {
            schema_error(format!("events file {} line: {error}", path.display()))
        })?);
    }
    Ok(events)
}

fn section_filter(section: &str) -> Result<Vec<&'static str>, StageError> {
    match section {
        "all" => Ok(vec![
            "summary",
            "verdict",
            "tests",
            "measurements",
            "events",
            "artifacts",
            "cleanup",
        ]),
        "summary" => Ok(vec!["summary"]),
        "verdict" => Ok(vec!["verdict"]),
        "tests" => Ok(vec!["tests"]),
        "measurements" => Ok(vec!["measurements"]),
        "events" => Ok(vec!["events"]),
        "artifacts" => Ok(vec!["artifacts"]),
        "cleanup" => Ok(vec!["cleanup"]),
        other => Err(query_error(format!(
            "unknown evidence section '{other}' (expected summary, verdict, tests, measurements, events, artifacts, cleanup or all)"
        ))),
    }
}

pub fn show_evidence(root: &Path, id: &str, section: &str) -> Result<Value, StageError> {
    let sections = section_filter(section)?;
    match resolve_bundle(root, id)? {
        ResolvedBundle::V2 { verified, relative } => {
            let mut map = serde_json::Map::new();
            for name in sections {
                match name {
                    "summary" => {
                        let summary = json!({
                            "run_id": verified.run_id,
                            "mode": verified.mode.as_str(),
                            "state": verified.run.state.as_str(),
                            "result": verified.result.as_str(),
                            "created_at": verified.run.created_at,
                            "started_at": verified.run.started_at,
                            "ended_at": verified.run.ended_at,
                            "duration_ms": verified.run.duration_ms,
                            "selection": verified.run.selection,
                            "summary": verified.verdict.summary,
                            "cleanup": {
                                "status": verified.verdict.cleanup.status.as_str(),
                                "verified": verified.verdict.cleanup.verified,
                            },
                            "partial_state": verified.verdict.partial_state.present,
                            "degraded": verified.verdict.degraded,
                            "recovery": verified.verdict.recovery,
                            "files": {
                                "verdict": "verdict.json",
                                "provenance": "provenance.json",
                                "fingerprint": "fingerprint.json",
                                "measurements": verified.measurements.as_ref().map(|_| "measurements.json"),
                                "events": "events.ndjson",
                                "artifacts": "artifacts/manifest.json",
                                "capture": "capture.json",
                                "cleanup": "cleanup.json",
                                "integrity": "integrity.json",
                            },
                            "trust": if verified.import.is_some() { "imported" } else { "local" },
                            "imported": verified.import,
                        });
                        map.insert(String::from(name), summary);
                    }
                    "verdict" => {
                        map.insert(
                            String::from(name),
                            serde_json::to_value(&verified.verdict).unwrap_or(Value::Null),
                        );
                    }
                    "tests" => {
                        map.insert(
                            String::from(name),
                            serde_json::to_value(&verified.verdict.tests).unwrap_or(Value::Null),
                        );
                    }
                    "measurements" => {
                        let doc = verified.measurements.clone().unwrap_or_else(|| {
                            MeasurementsDocument::new(&verified.run_id, Vec::new())
                        });
                        map.insert(
                            String::from(name),
                            serde_json::to_value(&doc).unwrap_or(Value::Null),
                        );
                    }
                    "events" => {
                        let events = read_events_lines(&verified.path.join("events.ndjson"))?;
                        map.insert(String::from(name), Value::Array(events));
                    }
                    "artifacts" => {
                        let manifest = verified.artifacts.clone().unwrap_or_else(|| {
                            evidence_v2::ArtifactManifest::new(&verified.run_id, Vec::new())
                        });
                        map.insert(
                            String::from(name),
                            serde_json::to_value(&manifest).unwrap_or(Value::Null),
                        );
                    }
                    "cleanup" => {
                        let cleanup_path = verified.path.join("cleanup.json");
                        let text = fs::read_to_string(&cleanup_path).map_err(|error| {
                            io_error(format!(
                                "read cleanup file {}: {error}",
                                cleanup_path.display()
                            ))
                        })?;
                        let value: Value = serde_json::from_str(&text).map_err(|error| {
                            schema_error(format!(
                                "invalid cleanup json {}: {error}",
                                cleanup_path.display()
                            ))
                        })?;
                        map.insert(String::from(name), value);
                    }
                    _ => {}
                }
            }
            Ok(json!({
                "schema_version": 2,
                "schema": "v2",
                "id": verified.run_id,
                "run_id": verified.run_id,
                "mode": verified.mode.as_str(),
                "result": verified.result.as_str(),
                "verified": true,
                "trust": if verified.import.is_some() { "imported" } else { "local" },
                "bundle_dir": relative,
                "section": section,
                "sections": Value::Object(map),
            }))
        }
        ResolvedBundle::Legacy {
            id,
            kind,
            mode,
            verdict,
            path,
            relative,
            legacy,
        } => {
            let mut map = serde_json::Map::new();
            for name in sections {
                match name {
                    "summary" => {
                        map.insert(
                            String::from(name),
                            json!({
                                "run_id": id,
                                "mode": mode,
                                "kind": kind,
                                "result": legacy_result(&verdict),
                                "created_at": verdict.get("created_at"),
                                "legacy": legacy,
                                "path": relative,
                            }),
                        );
                    }
                    "verdict" | "all" => {
                        map.insert(String::from("verdict"), verdict.clone());
                    }
                    "tests" => {
                        let tests = verdict
                            .get("tests")
                            .cloned()
                            .unwrap_or_else(|| Value::Array(Vec::new()));
                        map.insert(String::from("tests"), tests);
                    }
                    "events" => {
                        let events = read_events_lines(&path.with_file_name("events.ndjson"))?;
                        map.insert(String::from("events"), Value::Array(events));
                    }
                    "artifacts" => {
                        let manifest = read_optional_legacy_json(
                            &path.with_file_name("manifest.json"),
                            "legacy artifact manifest",
                        )?
                        .unwrap_or_else(|| json!({"schema_version": 1, "artifacts": []}));
                        map.insert(String::from("artifacts"), manifest);
                    }
                    "measurements" => {
                        let doc = read_optional_legacy_json(
                            &path.with_file_name("measurements.json"),
                            "legacy measurements",
                        )?
                        .unwrap_or_else(|| {
                            json!({
                                "schema_version": 1,
                                "run_id": id,
                                "measurements": [],
                                "legacy": true
                            })
                        });
                        map.insert(String::from("measurements"), doc);
                    }
                    "cleanup" => {
                        let cleanup = read_optional_legacy_json(
                            &path.with_file_name("cleanup.json"),
                            "legacy cleanup",
                        )?
                        .unwrap_or(Value::Null);
                        map.insert(String::from("cleanup"), cleanup);
                    }
                    _ => {}
                }
            }
            Ok(json!({
                "schema_version": 2,
                "schema": if legacy { "v1" } else { "v2" },
                "id": id,
                "run_id": id,
                "kind": kind,
                "mode": mode,
                "result": legacy_result(&verdict),
                "verified": false,
                "legacy": legacy,
                "bundle_dir": relative,
                "section": section,
                "sections": Value::Object(map),
            }))
        }
    }
}

pub fn verify_evidence(root: &Path, id: &str) -> Result<Value, StageError> {
    match resolve_bundle(root, id)? {
        ResolvedBundle::V2 { verified, relative } => {
            let integrity_path = verified.path.join("integrity.json");
            let integrity_text = fs::read_to_string(&integrity_path).map_err(|error| {
                integrity_error(format!(
                    "read evidence file {}: {error}",
                    integrity_path.display()
                ))
            })?;
            let integrity_value: Value =
                serde_json::from_str(&integrity_text).map_err(|error| {
                    schema_error(format!(
                        "invalid evidence json in {}: {error}",
                        integrity_path.display()
                    ))
                })?;
            let integrity_files = integrity_value
                .get("files")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    schema_error(format!(
                        "integrity manifest {} is missing files array",
                        integrity_path.display()
                    ))
                })?
                .len();
            Ok(json!({
                "schema_version": 2,
                "schema": "v2",
                "id": verified.run_id,
                "run_id": verified.run_id,
                "mode": verified.mode.as_str(),
                "result": verified.result.as_str(),
                "verified": true,
                "integrity": {
                    "algorithm": "sha256",
                    "files": integrity_files,
                },
                "artifacts": verified.artifacts.as_ref().map(|manifest| manifest.artifacts.len()).unwrap_or(0),
                "measurements": verified.measurements.as_ref().map(|doc| doc.measurements.len()).unwrap_or(0),
                "trust": if verified.import.is_some() { "imported" } else { "local" },
                "bundle_dir": relative,
            }))
        }
        ResolvedBundle::Legacy {
            id,
            kind,
            mode,
            path,
            relative,
            legacy,
            ..
        } => {
            // Legacy v1 has no integrity manifest; readable, but never claimed sealed/verified.
            Ok(json!({
                "schema_version": 2,
                "schema": if legacy { "v1" } else { "v2" },
                "id": id,
                "run_id": id,
                "kind": kind,
                "mode": mode,
                "verified": false,
                "legacy": legacy,
                "readable": true,
                "bundle_dir": relative,
                "path": path.to_string_lossy(),
            }))
        }
    }
}

fn rehash_file(path: &Path) -> Result<(u64, String), StageError> {
    let bytes = fs::read(path).map_err(|error| {
        integrity_error(format!(
            "artifact '{}' is not readable: {error}",
            path.display()
        ))
    })?;
    Ok((
        u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        evidence_v2::sha256_hex(&bytes),
    ))
}

pub fn artifact_evidence(root: &Path, id: &str, verify: bool) -> Result<Value, StageError> {
    match resolve_bundle(root, id)? {
        ResolvedBundle::V2 { verified, relative } => {
            let manifest = verified.artifacts.clone().unwrap_or_else(|| {
                evidence_v2::ArtifactManifest::new(&verified.run_id, Vec::new())
            });
            let mut items = Vec::new();
            for artifact in &manifest.artifacts {
                let path = verified.path.join(&artifact.path);
                let metadata = fs::symlink_metadata(&path).map_err(|error| {
                    integrity_error(format!(
                        "artifact {} is missing or unreadable: {error}",
                        path.display()
                    ))
                })?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(integrity_error(format!(
                        "artifact {} is not a regular file",
                        path.display()
                    )));
                }
                let (bytes, sha256) = rehash_file(&path)?;
                let matches = bytes == artifact.bytes && sha256 == artifact.sha256;
                if verify && !matches {
                    return Err(integrity_error(format!(
                        "artifact {} failed rehash verification",
                        path.display()
                    ))
                    .with_details(json!({
                        "path": path.display().to_string(),
                        "expected_bytes": artifact.bytes,
                        "actual_bytes": bytes,
                        "expected_sha256": artifact.sha256,
                        "actual_sha256": sha256,
                    })));
                }
                let mut item = serde_json::to_value(artifact).unwrap_or(Value::Null);
                if let Some(object) = item.as_object_mut() {
                    object.insert(String::from("verified"), json!(matches));
                    object.insert(String::from("exists"), json!(true));
                }
                items.push(item);
            }
            Ok(json!({
                "schema_version": 2,
                "run_id": verified.run_id,
                "mode": verified.mode.as_str(),
                "verified": verify,
                "rehashed": verify,
                "bundle_dir": relative,
                "artifacts": items,
            }))
        }
        ResolvedBundle::Legacy {
            id, kind, relative, ..
        } => Ok(json!({
            "schema_version": 2,
            "run_id": id,
            "kind": kind,
            "legacy": true,
            "verified": false,
            "rehashed": false,
            "bundle_dir": relative,
            "artifacts": [],
        })),
    }
}

pub fn measurement_evidence(
    root: &Path,
    id: &str,
    test_filter: Option<&str>,
) -> Result<Value, StageError> {
    match resolve_bundle(root, id)? {
        ResolvedBundle::V2 { verified, relative } => {
            let doc = verified
                .measurements
                .clone()
                .unwrap_or_else(|| MeasurementsDocument::new(&verified.run_id, Vec::new()));
            let mut items: Vec<Value> = Vec::new();
            for item in &doc.measurements {
                if let Some(test) = test_filter {
                    if item.scope.test_id.as_deref() != Some(test) {
                        continue;
                    }
                }
                items.push(serde_json::to_value(item).unwrap_or(Value::Null));
            }
            let not_measured = items
                .iter()
                .filter(|item| item.get("quality").and_then(Value::as_str) == Some("not_measured"))
                .count();
            Ok(json!({
                "schema_version": 2,
                "run_id": verified.run_id,
                "mode": verified.mode.as_str(),
                "bundle_dir": relative,
                "test": test_filter,
                "measurements": items,
                "counts": {
                    "total": items.len(),
                    "not_measured": not_measured,
                },
            }))
        }
        ResolvedBundle::Legacy {
            id, kind, relative, ..
        } => Ok(json!({
            "schema_version": 2,
            "run_id": id,
            "kind": kind,
            "legacy": true,
            "bundle_dir": relative,
            "test": test_filter,
            "measurements": [],
        })),
    }
}

// ---------------------------------------------------------------------------
// Pins
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinRecord {
    pub run_id: String,
    pub reason: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinsFile {
    pub schema_version: u32,
    pub kind: String,
    #[serde(default)]
    pub pins: Vec<PinRecord>,
}

impl Default for PinsFile {
    fn default() -> Self {
        Self {
            schema_version: PINS_SCHEMA_VERSION,
            kind: String::from("pins"),
            pins: Vec::new(),
        }
    }
}

pub fn pins_path(root: &Path) -> PathBuf {
    root.join("pins.json")
}

pub fn load_pins(root: &Path) -> Result<PinsFile, StageError> {
    let path = pins_path(root);
    if !check_control_file_nofollow(&path)? {
        return Ok(PinsFile::default());
    }
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PinsFile::default())
        }
        Err(error) => {
            return Err(io_error(format!(
                "read pins file {}: {error}",
                path.display()
            )))
        }
    };
    let pins: PinsFile = serde_json::from_str(&text)
        .map_err(|error| schema_error(format!("pins.json is invalid: {error}")))?;
    if pins.schema_version != PINS_SCHEMA_VERSION || pins.kind != "pins" {
        return Err(schema_error(
            "pins.json has unsupported schema_version or kind",
        ));
    }
    Ok(pins)
}

fn write_pins(root: &Path, pins: &PinsFile) -> Result<(), StageError> {
    let path = pins_path(root);
    check_control_file_nofollow(&path)?;
    let mut sorted = pins.clone();
    sorted.pins.sort_by(|a, b| a.run_id.cmp(&b.run_id));
    sorted.pins.dedup_by(|a, b| a.run_id == b.run_id);
    let mut text = serde_json::to_string_pretty(&sorted)
        .map_err(|error| schema_error(format!("serialize pins.json: {error}")))?;
    text.push('\n');
    store::write_atomic_private(&path, text.as_bytes(), 0o600)
}

fn parse_until(until: &str) -> Result<u64, StageError> {
    let trimmed = until.trim();
    if let Some(stamp) = parse_timestamp(trimmed) {
        return Ok(stamp);
    }
    if let Ok(date) = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let stamp = date
            .and_hms_opt(23, 59, 59)
            .and_then(|value| value.and_utc().timestamp().try_into().ok())
            .ok_or_else(|| query_error(format!("--until date out of range '{until}'")))?;
        return Ok(stamp);
    }
    Err(query_error(format!(
        "invalid --until '{until}' (expected YYYY-MM-DD or RFC3339)"
    )))
}

pub fn pin_evidence(
    root: &Path,
    run_id: &str,
    reason: &str,
    until: Option<&str>,
    now_unix: u64,
) -> Result<Value, StageError> {
    if reason.trim().is_empty() {
        return Err(query_error("pin requires a non-empty --reason"));
    }
    let _guard = evidence_lock(root, OPERATOR_LOCK_BUDGET)?;
    // Confirm the target exists (v2 or legacy readable bundle) while holding the lock so a
    // concurrent prune cannot delete it between resolve and pin write.
    let resolved = resolve_bundle(root, run_id)?;
    let canonical_id = match &resolved {
        ResolvedBundle::V2 { verified, .. } => verified.run_id.clone(),
        ResolvedBundle::Legacy { id, .. } => id.clone(),
    };
    let expires_unix = match until {
        Some(text) => {
            let value = parse_until(text)?;
            if value <= now_unix {
                return Err(query_error("--until must be in the future"));
            }
            Some(value)
        }
        None => None,
    };
    let mut pins = load_pins(root)?;
    let record = PinRecord {
        run_id: canonical_id.clone(),
        reason: reason.trim().to_owned(),
        created_at: format_timestamp(now_unix),
        expires_at: expires_unix.map(format_timestamp),
    };
    if let Some(existing) = pins.pins.iter_mut().find(|pin| pin.run_id == canonical_id) {
        *existing = record.clone();
    } else {
        pins.pins.push(record.clone());
    }
    write_pins(root, &pins)?;
    Ok(json!({
        "schema_version": PINS_SCHEMA_VERSION,
        "pin": record,
        "pins": pins.pins,
    }))
}

pub fn unpin_evidence(root: &Path, run_id: &str) -> Result<Value, StageError> {
    let _guard = evidence_lock(root, OPERATOR_LOCK_BUDGET)?;
    let mut pins = load_pins(root)?;
    let before = pins.pins.len();
    pins.pins.retain(|pin| pin.run_id != run_id);
    let removed = before != pins.pins.len();
    if removed {
        write_pins(root, &pins)?;
    }
    Ok(json!({
        "schema_version": PINS_SCHEMA_VERSION,
        "run_id": run_id,
        "removed": removed,
        "pins": pins.pins,
    }))
}

pub fn list_pins(root: &Path, now_unix: u64) -> Result<Value, StageError> {
    let pins = load_pins(root)?;
    let items: Vec<Value> = pins
        .pins
        .iter()
        .map(|pin| {
            let expires_unix = pin.expires_at.as_deref().and_then(parse_timestamp);
            let expired = expires_unix.is_some_and(|value| value < now_unix);
            json!({
                "run_id": pin.run_id,
                "reason": pin.reason,
                "created_at": pin.created_at,
                "expires_at": pin.expires_at,
                "expired": expired,
            })
        })
        .collect();
    Ok(json!({
        "schema_version": PINS_SCHEMA_VERSION,
        "pins": items,
    }))
}

// ---------------------------------------------------------------------------
// Retention and prune
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub keep_completed: usize,
    pub keep_failed: usize,
    pub max_age_secs: u64,
    pub max_bytes: u64,
    pub doctor_bundles: usize,
    pub staging_grace_secs: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            keep_completed: RETENTION_KEEP_COMPLETED,
            keep_failed: RETENTION_KEEP_FAILED,
            max_age_secs: RETENTION_MAX_AGE_SECS,
            max_bytes: RETENTION_MAX_BYTES,
            doctor_bundles: RETENTION_DOCTOR_BUNDLES,
            staging_grace_secs: RETENTION_STAGING_GRACE_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneOptions {
    pub kind: Option<String>,
    pub keep_completed: Option<usize>,
    pub keep_failed: Option<usize>,
    pub max_age_secs: Option<u64>,
    pub max_bytes: Option<u64>,
    pub dry_run: bool,
    pub force: bool,
}

impl Default for PruneOptions {
    fn default() -> Self {
        Self {
            kind: None,
            keep_completed: None,
            keep_failed: None,
            max_age_secs: None,
            max_bytes: None,
            dry_run: true,
            force: false,
        }
    }
}

#[derive(Debug, Clone)]
struct Candidate {
    id: String,
    kind: String,
    mode: Option<String>,
    result: Option<String>,
    bytes: u64,
    created_unix: u64,
    path: PathBuf,
    is_composite: bool,
}

impl Candidate {
    fn entry_json(&self, reason: &str) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "mode": self.mode,
            "result": self.result,
            "bytes": self.bytes,
            "reason": reason,
        })
    }
}

fn candidate_size(path: &Path) -> Result<u64, StageError> {
    file_size_tree(path)
}

fn composite_references_excluding(
    root: &Path,
    removed_composites: &BTreeSet<String>,
) -> Result<BTreeSet<String>, StageError> {
    let mut refs = BTreeSet::new();
    let mut consider = |id: &str, value: &Value| {
        if removed_composites.contains(id) {
            return;
        }
        for key in ["twin_run_id", "shadow_run_id"] {
            if let Some(run_id) = value.get(key).and_then(Value::as_str) {
                if !run_id.trim().is_empty() {
                    refs.insert(run_id.to_owned());
                }
            }
        }
        if let Some(twin) = value.get("twin") {
            if let Some(run_id) = twin.get("run_id").and_then(Value::as_str) {
                refs.insert(run_id.to_owned());
            }
        }
        if let Some(shadow) = value.get("shadow") {
            if let Some(run_id) = shadow.get("run_id").and_then(Value::as_str) {
                refs.insert(run_id.to_owned());
            }
        }
    };
    if let Some(entries) = read_dir_if_present(root)? {
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("composite-") && name.ends_with(".json") {
                let stem = name
                    .trim_start_matches("composite-")
                    .trim_end_matches(".json")
                    .to_owned();
                if let Some(value) = read_legacy_verdict(&entry.path())? {
                    consider(&stem, &value);
                }
            }
        }
    }
    let composites_dir = root.join("composites");
    if let Some(entries) = read_dir_if_present(&composites_dir)? {
        for entry in entries {
            if entry.path().extension().and_then(|ext| ext.to_str()) == Some("json") {
                let stem = entry
                    .path()
                    .file_stem()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if let Some(value) = read_legacy_verdict(&entry.path())? {
                    consider(&stem, &value);
                }
            }
        }
    }
    Ok(refs)
}

fn pending_cleanup_ids(root: &Path) -> Result<BTreeSet<String>, StageError> {
    let mut ids = BTreeSet::new();
    let dir = root.join("pending-cleanup");
    if !check_control_dir_nofollow(&dir)? {
        return Ok(ids);
    }
    if let Some(entries) = read_dir_if_present(&dir)? {
        for entry in entries {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|error| {
                io_error(format!(
                    "stat pending cleanup marker {}: {error}",
                    path.display()
                ))
            })?;
            if meta.file_type().is_symlink() {
                return Err(unsafe_control_path_error(&path, "non-symlink regular file"));
            }
            if !meta.file_type().is_file() {
                continue;
            }
            if let Some(stem) = path.file_stem().and_then(|value| value.to_str()) {
                ids.insert(stem.to_owned());
            }
            let text = fs::read_to_string(&path).map_err(|error| {
                io_error(format!(
                    "read pending cleanup marker {}: {error}",
                    path.display()
                ))
            })?;
            let value: Value = serde_json::from_str(&text).map_err(|error| {
                schema_error(format!(
                    "invalid pending cleanup marker {}: {error}",
                    path.display()
                ))
            })?;
            if let Some(run_id) = value.get("run_id").and_then(Value::as_str) {
                ids.insert(run_id.to_owned());
            }
        }
    }
    Ok(ids)
}

fn collect_candidates(root: &Path, kind: Option<&str>) -> Result<Vec<Candidate>, StageError> {
    let mut candidates = Vec::new();
    // v2 bundles
    let summaries = evidence_v2::list_bundles(root)?;
    for summary in summaries {
        if let Some(error) = &summary.error {
            return Err(integrity_error(format!(
                "evidence bundle {} metadata is unreadable or invalid: {error}",
                summary.path.display()
            )));
        }
        let entry_kind = summary.mode.as_str().to_owned();
        if let Some(filter) = kind {
            let matches = filter == "all"
                || filter == "run"
                || filter == entry_kind
                || (filter == "legacy" && summary.schema == "v1");
            if !matches {
                continue;
            }
        }
        let created_unix = summary
            .created_at
            .as_deref()
            .and_then(parse_timestamp)
            .or_else(|| parse_timestamp(&stamp_from_compact_run_id(&summary.run_id)))
            .ok_or_else(|| {
                schema_error(format!(
                    "evidence bundle {} has an invalid created_at timestamp",
                    summary.path.display()
                ))
            })?;
        candidates.push(Candidate {
            id: summary.run_id,
            kind: entry_kind,
            mode: Some(summary.mode.as_str().to_owned()),
            result: summary.result.map(|value| value.as_str().to_owned()),
            bytes: candidate_size(&summary.path)?,
            created_unix,
            path: summary.path,
            is_composite: false,
        });
    }
    // v2 composites
    let composites_dir = root.join("composites");
    if let Some(entries) = read_dir_if_present(&composites_dir)? {
        for entry in entries {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            if !entry_is_file(&path)? {
                continue;
            }
            let include = match kind {
                None | Some("all") | Some("composite") => true,
                Some("legacy") => false,
                _ => false,
            };
            if !include {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let stem = name.strip_suffix(".json").unwrap_or(&name).to_owned();
            let verdict = read_legacy_verdict(&path)?.ok_or_else(|| {
                io_error(format!(
                    "v2 composite {} disappeared during prune",
                    path.display()
                ))
            })?;
            let created_unix = verdict
                .get("created_at")
                .and_then(Value::as_str)
                .and_then(parse_timestamp)
                .or_else(|| parse_timestamp(&legacy_stamp_from_name(&stem)))
                .ok_or_else(|| {
                    schema_error(format!(
                        "v2 composite {} has an invalid timestamp",
                        path.display()
                    ))
                })?;
            candidates.push(Candidate {
                id: stem,
                kind: String::from("composite"),
                mode: None,
                result: legacy_result(&verdict).map(str::to_owned),
                bytes: candidate_size(&path)?,
                created_unix,
                path,
                is_composite: true,
            });
        }
    }
    // legacy runs and shadow dirs
    for (dir_path, dir_kind, mode) in [
        (root.join("runs"), "twin", Some("twin")),
        (root.join("shadow"), "shadow", Some("shadow")),
    ] {
        if let Some(entries) = read_dir_if_present(&dir_path)? {
            for entry in entries {
                let path = entry.path();
                if !entry_is_dir(&path)? {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if dir_kind == "twin"
                    && matches!(name.as_str(), "shadow" | "twin" | "bare" | "matrix")
                {
                    continue;
                }
                if !entry_is_file(&path.join("verdict.json"))? {
                    continue;
                }
                let include_legacy = match kind {
                    None => false,
                    Some(filter) => filter == "all" || filter == "legacy" || filter == dir_kind,
                };
                if !include_legacy {
                    continue;
                }
                let verdict_path = path.join("verdict.json");
                let verdict = read_legacy_verdict(&verdict_path)?.ok_or_else(|| {
                    io_error(format!(
                        "legacy verdict {} disappeared during prune",
                        verdict_path.display()
                    ))
                })?;
                let created_unix =
                    parse_timestamp(&legacy_stamp_from_name(&name)).ok_or_else(|| {
                        schema_error(format!(
                            "legacy evidence directory {} has an invalid timestamp",
                            path.display()
                        ))
                    })?;
                let result = legacy_result(&verdict).map(str::to_owned);
                candidates.push(Candidate {
                    id: name,
                    kind: dir_kind.to_owned(),
                    mode: mode.map(str::to_owned),
                    result,
                    bytes: candidate_size(&path)?,
                    created_unix,
                    path,
                    is_composite: false,
                });
            }
        }
    }
    // legacy composites
    if let Some(entries) = read_dir_if_present(root)? {
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("composite-") || !name.ends_with(".json") {
                continue;
            }
            if !entry_is_file(&path)? {
                continue;
            }
            match kind {
                None => continue,
                Some(filter) if !matches!(filter, "all" | "composite" | "legacy") => {
                    continue;
                }
                Some(_) => {}
            }
            let stem = name
                .strip_prefix("composite-")
                .and_then(|value| value.strip_suffix(".json"))
                .unwrap_or(&name)
                .to_owned();
            let verdict = read_legacy_verdict(&path)?.ok_or_else(|| {
                io_error(format!(
                    "legacy composite {} disappeared during prune",
                    path.display()
                ))
            })?;
            candidates.push(Candidate {
                id: stem.clone(),
                kind: String::from("composite"),
                mode: None,
                result: legacy_result(&verdict).map(str::to_owned),
                bytes: candidate_size(&path)?,
                created_unix: parse_timestamp(&legacy_stamp_from_name(&stem)).ok_or_else(|| {
                    schema_error(format!(
                        "legacy composite {} has an invalid timestamp",
                        path.display()
                    ))
                })?,
                path,
                is_composite: true,
            });
        }
    }
    candidates.sort_by(|a, b| {
        b.created_unix
            .cmp(&a.created_unix)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(candidates)
}

fn tombstone_path(root: &Path) -> PathBuf {
    root.join("tombstones.jsonl")
}

fn append_tombstone(root: &Path, entry: &Value) -> Result<(), StageError> {
    let path = tombstone_path(root);
    check_control_file_nofollow(&path)?;
    let mut line = serde_json::to_string(entry)
        .map_err(|error| schema_error(format!("serialize prune tombstone: {error}")))?;
    line.push('\n');
    store::append_bytes_private(&path, line.as_bytes(), 0o600)?;
    store::sync_file(&path)
}

/// Validate `.trash` and every entry inside it using `lstat` before any entry is deleted.
/// Refuses the whole cleanup with `unsafe_control_path` if `.trash` or any child is a symlink
/// or unexpected file type.
fn collect_trash_entries_nofollow(root: &Path) -> Result<Vec<(PathBuf, bool)>, StageError> {
    let trash = root.join(".trash");
    if !check_control_dir_nofollow(&trash)? {
        return Ok(Vec::new());
    }
    let entries = match fs::read_dir(&trash) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(io_error(format!(
                "read evidence trash {}: {error}",
                trash.display()
            )))
        }
    };
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => paths.push(entry.path()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(io_error(format!(
                    "read evidence trash {}: {error}",
                    trash.display()
                )))
            }
        }
    }
    paths.sort();
    let mut validated = Vec::with_capacity(paths.len());
    for path in paths {
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(io_error(format!(
                    "stat evidence trash entry {}: {error}",
                    path.display()
                )))
            }
        };
        if meta.file_type().is_symlink()
            || !(meta.file_type().is_dir() || meta.file_type().is_file())
        {
            return Err(unsafe_control_path_error(
                &path,
                "non-symlink directory or regular file",
            ));
        }
        validated.push((path, meta.file_type().is_dir()));
    }
    Ok(validated)
}

/// Delete trash entries already validated by [`collect_trash_entries_nofollow`] or
/// [`move_to_trash_nofollow`]. Call outside the evidence mutation lock (§4.4).
fn delete_validated_trash_entries(entries: Vec<(PathBuf, bool)>) -> Result<usize, StageError> {
    let mut cleaned = 0usize;
    for (path, is_dir) in entries {
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(io_error(format!(
                    "stat evidence trash entry {}: {error}",
                    path.display()
                )))
            }
        };
        if meta.file_type().is_symlink() || meta.file_type().is_dir() != is_dir {
            return Err(unsafe_control_path_error(
                &path,
                "non-symlink directory or regular file",
            ));
        }
        if is_dir {
            store::remove_dir_all_if_exists(&path)?;
        } else {
            store::remove_file_if_exists(&path)?;
        }
        cleaned += 1;
    }
    Ok(cleaned)
}

fn trash_name(kind: &str, id: &str) -> String {
    let cleaned: String = format!("{kind}-{id}")
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    cleaned.trim_matches('.').chars().take(120).collect()
}

fn move_to_trash_nofollow(
    root: &Path,
    candidate: &Candidate,
) -> Result<(PathBuf, bool), StageError> {
    let trash_dir = root.join(".trash");
    check_control_dir_nofollow(&trash_dir)?;
    store::ensure_private_dir(&trash_dir)?;
    let mut name = trash_name(&candidate.kind, &candidate.id);
    let mut target = trash_dir.join(&name);
    let mut suffix = 0u32;
    while target.exists() {
        suffix = suffix.saturating_add(1);
        name = format!("{}-{suffix}", trash_name(&candidate.kind, &candidate.id));
        target = trash_dir.join(&name);
    }
    let was_dir = entry_is_dir(&candidate.path)?;
    if was_dir {
        store::make_tree_writable(&candidate.path)?;
    }
    store::rename_file(&candidate.path, &target)?;
    Ok((target, was_dir))
}

pub fn prune_evidence(
    root: &Path,
    options: &PruneOptions,
    now_unix: u64,
) -> Result<Value, StageError> {
    let mut policy = RetentionPolicy::default();
    if let Some(keep) = options.keep_completed {
        policy.keep_completed = keep;
    }
    if let Some(keep) = options.keep_failed {
        policy.keep_failed = keep;
    }
    if let Some(age) = options.max_age_secs {
        policy.max_age_secs = age;
    }
    if let Some(bytes) = options.max_bytes {
        policy.max_bytes = bytes;
    }
    let kind = options.kind.as_deref().unwrap_or("all");
    if ![
        "all",
        "run",
        "twin",
        "shadow",
        "bare",
        "composite",
        "legacy",
    ]
    .contains(&kind)
    {
        return Err(query_error(format!("unknown prune kind '{kind}'")));
    }
    let mut effective_options = options.clone();
    effective_options.kind = Some(kind.to_owned());
    let mut lock_guard = if options.dry_run {
        None
    } else {
        check_control_dir_nofollow(root)?;
        Some(evidence_lock(root, OPERATOR_LOCK_BUDGET)?)
    };
    let existing_trash = if options.dry_run {
        Vec::new()
    } else {
        let trash = collect_trash_entries_nofollow(root)?;
        check_control_file_nofollow(&tombstone_path(root))?;
        check_control_dir_nofollow(&root.join("pending-cleanup"))?;
        check_control_file_nofollow(&pins_path(root))?;
        trash
    };
    let mut pins = load_pins(root)?;
    let now_text = format_timestamp(now_unix);
    let pinned: BTreeSet<String> = pins
        .pins
        .iter()
        .filter(|pin| {
            pin.expires_at
                .as_deref()
                .and_then(parse_timestamp)
                .map(|expires| expires >= now_unix)
                .unwrap_or(true)
        })
        .map(|pin| pin.run_id.clone())
        .collect();
    let cleanup_ids = pending_cleanup_ids(root)?;
    let candidates = collect_candidates(root, Some(kind))?;
    let mut selected: Vec<(usize, &Candidate, String)> = Vec::new();
    let mut skipped: Vec<Value> = Vec::new();

    // Select composites by retention first so we know whether references remain.
    let mut composite_selected_ids = BTreeSet::new();
    {
        let mut comps: Vec<&Candidate> = candidates
            .iter()
            .filter(|item| item.is_composite && !pinned.contains(&item.id))
            .collect();
        comps.sort_by(|a, b| {
            b.created_unix
                .cmp(&a.created_unix)
                .then_with(|| b.id.cmp(&a.id))
        });
        for (index, item) in comps.iter().enumerate() {
            let too_old = policy.max_age_secs > 0
                && now_unix > item.created_unix.saturating_add(policy.max_age_secs);
            let beyond_keep = index >= policy.keep_failed;
            if too_old || beyond_keep {
                composite_selected_ids.insert(item.id.clone());
            }
        }
    }
    // References from composites that are NOT selected remain protected.
    let remaining_refs = composite_references_excluding(root, &composite_selected_ids)?;

    // Helper deciding reasons for a run candidate given retention thresholds.
    let mut run_candidates: Vec<&Candidate> = candidates
        .iter()
        .filter(|item| !item.is_composite)
        .collect();
    run_candidates.sort_by(|a, b| {
        b.created_unix
            .cmp(&a.created_unix)
            .then_with(|| b.id.cmp(&a.id))
    });
    let mut completed_seen = 0usize;
    let mut failed_seen = 0usize;
    let mut retained_runs: Vec<&Candidate> = Vec::new();
    for item in run_candidates {
        let is_completed = matches!(item.result.as_deref(), Some("pass"));
        if pinned.contains(&item.id) {
            skipped.push(
                json!({"id": item.id, "kind": item.kind, "bytes": item.bytes, "reason": "pinned"}),
            );
            retained_runs.push(item);
            continue;
        }
        if cleanup_ids.contains(&item.id) && !options.force {
            skipped.push(json!({"id": item.id, "kind": item.kind, "bytes": item.bytes, "reason": "pending_cleanup"}));
            retained_runs.push(item);
            continue;
        }
        if remaining_refs.contains(&item.id) {
            skipped.push(json!({"id": item.id, "kind": item.kind, "bytes": item.bytes, "reason": "referenced_by_composite"}));
            retained_runs.push(item);
            continue;
        }
        let too_old = policy.max_age_secs > 0
            && now_unix > item.created_unix.saturating_add(policy.max_age_secs);
        if is_completed {
            completed_seen += 1;
            let beyond_keep = completed_seen > policy.keep_completed;
            if too_old || beyond_keep {
                let reason = if too_old {
                    "older_than_retention"
                } else {
                    "beyond_keep_completed"
                };
                selected.push((0, item, String::from(reason)));
            } else {
                retained_runs.push(item);
            }
        } else {
            failed_seen += 1;
            let beyond_keep = failed_seen > policy.keep_failed;
            if too_old || beyond_keep {
                let reason = if too_old {
                    "older_than_retention"
                } else {
                    "beyond_keep_failed"
                };
                selected.push((0, item, String::from(reason)));
            } else {
                retained_runs.push(item);
            }
        }
    }
    for item in candidates.iter().filter(|item| item.is_composite) {
        if composite_selected_ids.contains(&item.id) {
            let reason = if pinned.contains(&item.id) {
                "pinned"
            } else {
                "beyond_keep_composites"
            };
            if pinned.contains(&item.id) {
                skipped.push(json!({"id": item.id, "kind": "composite", "bytes": item.bytes, "reason": "pinned"}));
            } else {
                selected.push((1, item, String::from(reason)));
            }
        } else if pinned.contains(&item.id) {
            skipped.push(json!({"id": item.id, "kind": "composite", "bytes": item.bytes, "reason": "pinned"}));
        }
    }

    // Byte cap: count all retained (non-selected) candidates and prune oldest non-protected.
    let mut retained_bytes: u64 = retained_runs.iter().map(|item| item.bytes).sum::<u64>()
        + candidates
            .iter()
            .filter(|item| item.is_composite && !composite_selected_ids.contains(&item.id))
            .map(|item| item.bytes)
            .sum::<u64>();
    if policy.max_bytes > 0 && retained_bytes > policy.max_bytes {
        let mut eligible: Vec<&Candidate> = retained_runs
            .iter()
            .copied()
            .filter(|item| {
                !pinned.contains(&item.id)
                    && (!cleanup_ids.contains(&item.id) || options.force)
                    && !remaining_refs.contains(&item.id)
                    && !selected.iter().any(|(_, chosen, _)| chosen.id == item.id)
            })
            .collect();
        eligible.sort_by(|a, b| {
            a.created_unix
                .cmp(&b.created_unix)
                .then_with(|| a.id.cmp(&b.id))
        });
        for item in eligible {
            if retained_bytes <= policy.max_bytes {
                break;
            }
            let is_already_selected = selected
                .iter()
                .any(|(_, chosen, _)| chosen.id == item.id && chosen.kind == item.kind);
            if is_already_selected {
                continue;
            }
            selected.push((0, item, String::from("over_byte_budget")));
            retained_bytes = retained_bytes.saturating_sub(item.bytes);
        }
    }
    // Deletion order: composites before runs; oldest/newest stable by id.
    selected.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.created_unix.cmp(&a.1.created_unix))
            .then_with(|| b.1.id.cmp(&a.1.id))
    });
    let mut entries: Vec<Value> = Vec::new();
    for (_, candidate, reason) in &selected {
        entries.push(candidate.entry_json(reason));
    }
    let bytes_reclaimed: u64 = selected.iter().map(|(_, item, _)| item.bytes).sum();
    let expired_pins: Vec<String> = pins
        .pins
        .iter()
        .filter(|pin| {
            pin.expires_at
                .as_deref()
                .and_then(parse_timestamp)
                .is_some_and(|value| value < now_unix)
        })
        .map(|pin| pin.run_id.clone())
        .collect();

    let mut trash_cleaned = 0usize;
    let mut trashed_targets: Vec<(PathBuf, bool)> = Vec::new();
    if !options.dry_run {
        for (_, candidate, reason) in &selected {
            // Tombstone entry does not include paths or content.
            let tombstone = json!({
                "schema_version": 2,
                "type": "evidence.pruned",
                "category": "evidence",
                "id": candidate.id,
                "kind": candidate.kind,
                "mode": candidate.mode,
                "result": candidate.result,
                "size": candidate.bytes,
                "reason": reason,
                "ts": now_text,
                "ts_unix": now_unix,
            });
            append_tombstone(root, &tombstone)?;
            trashed_targets.push(move_to_trash_nofollow(root, candidate)?);
        }
        // Remove expired pins and write control metadata.
        if !expired_pins.is_empty() {
            pins.pins.retain(|pin| !expired_pins.contains(&pin.run_id));
            write_pins(root, &pins)?;
        }
        // Release the evidence mutation lock before recursively deleting `.trash` (§4.4).
        drop(lock_guard.take());
        trash_cleaned = delete_validated_trash_entries(existing_trash)?;
        delete_validated_trash_entries(trashed_targets)?;
    }
    let policy_json = json!({
        "keep_completed": policy.keep_completed,
        "keep_failed": policy.keep_failed,
        "max_age_secs": policy.max_age_secs,
        "max_bytes": policy.max_bytes,
        "doctor_bundles": policy.doctor_bundles,
        "staging_grace_secs": policy.staging_grace_secs,
    });
    Ok(json!({
        "schema_version": 2,
        "dry_run": options.dry_run,
        "kind": kind,
        "policy": policy_json,
        "entries": entries,
        "skipped": skipped,
        "bytes_reclaimed": bytes_reclaimed,
        "trash_cleaned": trash_cleaned,
        "pins_expired": expired_pins,
        "now_unix": now_unix,
        "tombstone_path": "tombstones.jsonl",
    }))
}

/// Shared prune path for CLI-offline and daemon: prune evidence, prune expired event archives,
/// expose the retained event floor and emit the durable `evidence.pruned` event through `emit`.
pub fn prune_evidence_shared<F>(
    root: &Path,
    options: &PruneOptions,
    now_unix: u64,
    event_log: &EventLog,
    emit: F,
) -> Result<Value, StageError>
where
    F: FnOnce(EventV2) -> Result<EventV2, StageError>,
{
    let mut value = prune_evidence(root, options, now_unix)?;
    if options.dry_run {
        return Ok(value);
    }
    let removed_events = event_log.prune_expired(now_unix)?;
    let page = event_log.read_after(None, &EventFilter::default(), Some(1), 1)?;
    if let Some(object) = value.as_object_mut() {
        object.insert(
            String::from("events_pruned_archives"),
            json!(removed_events),
        );
        object.insert(
            String::from("retained_from_seq"),
            json!(page.retained_from_seq),
        );
    }
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0) as u64;
    let pruned_entries: Vec<Value> = value
        .get("entries")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    json!({
                        "id": item.get("id"),
                        "kind": item.get("kind"),
                        "mode": item.get("mode"),
                        "result": item.get("result"),
                        "size": item.get("bytes"),
                        "reason": item.get("reason"),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let event = EventV2::new(
        now_unix,
        0,
        "evidence.pruned",
        EventCategoryV2::Evidence,
        format!("pruned {entries} evidence item(s)"),
    )
    .with_action(Some(String::from("evidence.pruned")))
    .with_data(json!({
        "count": entries,
        "bytes_reclaimed": value.get("bytes_reclaimed"),
        "dry_run": false,
        "entries": pruned_entries,
        "ts": format_timestamp(now_unix),
    }));
    emit(event)?;
    Ok(value)
}

pub fn prune_doctor_bundles(root: &Path, keep: usize) -> Result<usize, StageError> {
    let dir = root.join("doctor-bundles");
    if !check_control_dir_nofollow(&dir)? {
        return Ok(0);
    }
    let _guard = evidence_lock(root, OPERATOR_LOCK_BUDGET)?;
    prune_doctor_bundles_unlocked(root, keep)
}

fn prune_doctor_bundles_unlocked(root: &Path, keep: usize) -> Result<usize, StageError> {
    let dir = root.join("doctor-bundles");
    if !check_control_dir_nofollow(&dir)? {
        return Ok(0);
    }
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(io_error(format!(
                "read doctor bundles directory {}: {error}",
                dir.display()
            )))
        }
    };
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            io_error(format!(
                "read doctor bundles directory {}: {error}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| io_error(format!("stat doctor bundle {}: {error}", path.display())))?;
        if meta.is_file()
            && !meta.file_type().is_symlink()
            && path
                .file_name()
                .map(|name| name.to_string_lossy().ends_with(".stage-diag.tar.gz"))
                .unwrap_or(false)
        {
            files.push(path);
        }
    }
    files.sort();
    let remove = files.len().saturating_sub(keep);
    for path in files.into_iter().take(remove) {
        store::remove_file_if_exists(&path)?;
    }
    Ok(remove)
}

/// Apply only safe user-scope repairs for `doctor --fix`: clean crash-left trash, remove
/// expired pins and trim doctor bundles. Never touches config, SIP, sessions, labels or accounts.
pub fn safe_user_scope_fixes(root: &Path, now_unix: u64) -> Result<Vec<Value>, StageError> {
    let mut fixes = Vec::new();
    let root_existed = check_control_dir_nofollow(root)?;
    let guard = evidence_lock(root, OPERATOR_LOCK_BUDGET)?;
    if !root_existed {
        store::ensure_private_dir(root)?;
        fixes.push(json!({"action": "ensure_evidence_root", "path": "evidence"}));
    }
    let trash_entries = collect_trash_entries_nofollow(root)?;
    let mut pins = load_pins(root)?;
    let expired: Vec<String> = pins
        .pins
        .iter()
        .filter(|pin| {
            pin.expires_at
                .as_deref()
                .and_then(parse_timestamp)
                .is_some_and(|value| value < now_unix)
        })
        .map(|pin| pin.run_id.clone())
        .collect();
    if !expired.is_empty() {
        pins.pins.retain(|pin| !expired.contains(&pin.run_id));
        write_pins(root, &pins)?;
        fixes.push(json!({"action": "remove_expired_pins", "count": expired.len()}));
    }
    let removed = prune_doctor_bundles_unlocked(root, RETENTION_DOCTOR_BUNDLES)?;
    if removed > 0 {
        fixes.push(json!({"action": "prune_doctor_bundles", "count": removed}));
    }
    // Release the evidence mutation lock before recursively deleting `.trash` (§4.4).
    drop(guard);
    let trash_cleaned = delete_validated_trash_entries(trash_entries)?;
    if trash_cleaned > 0 {
        fixes.push(json!({"action": "clean_evidence_trash", "count": trash_cleaned}));
    }
    Ok(fixes)
}

/// Stable timestamp derived from retained evidence metadata for deterministic diagnostic bundles.
pub fn deterministic_evidence_timestamp(root: &Path) -> Result<u64, StageError> {
    let mut latest = 0u64;
    for bundle in evidence_v2::list_bundles(root)? {
        if let Some(error) = bundle.error {
            return Err(integrity_error(format!(
                "evidence bundle {} metadata is unreadable: {error}",
                bundle.path.display()
            )));
        }
        if let Some(stamp) = bundle.created_at.as_deref().and_then(parse_timestamp) {
            latest = latest.max(stamp);
        }
    }
    Ok(latest)
}

/// Compute a deterministic doctor JSON value with a redaction report for the bundle.
pub use crate::evidence_archive::{DiagnosticEntries, DiagnosticEntry, DiagnosticSource};

pub fn doctor_bundle_entries(
    report: &Value,
    redactor: &Redactor,
    now_unix: u64,
    log_tail: Vec<Value>,
) -> Result<(DiagnosticEntries, u64), StageError> {
    let (scrubbed_report, report_counts) = redactor.scrub_with_report(report, now_unix);
    let mut counts = report_counts.counts_by_rule;
    let mut entries = vec![DiagnosticEntry {
        path: String::from("doctor.json"),
        source: DiagnosticSource::Json(scrubbed_report),
    }];
    if !log_tail.is_empty() {
        let (scrubbed_logs, local) = redactor.scrub_with_report(&Value::Array(log_tail), now_unix);
        for (key, value) in local.counts_by_rule {
            *counts.entry(key).or_insert(0) += value;
        }
        let items = match scrubbed_logs {
            Value::Array(items) => items,
            _ => Vec::new(),
        };
        entries.push(DiagnosticEntry {
            path: String::from("logs/daemon.tail.ndjson"),
            source: DiagnosticSource::Ndjson(items),
        });
    }
    let redaction = json!({
        "schema_version": 2,
        "kind": "redaction",
        "rules_version": stage_core::redact::REDACTION_RULES_VERSION,
        "applied_at": now_unix,
        "counts_by_rule": counts,
    });
    entries.push(DiagnosticEntry {
        path: String::from("redaction.json"),
        source: DiagnosticSource::Json(redaction),
    });
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((entries, counts.values().sum()))
}

pub fn redaction_report_value(redactor: &Redactor, value: &Value, now_unix: u64) -> Value {
    let (_, report) = redactor.scrub_with_report(value, now_unix);
    json!({
        "rules_version": report.rules_version,
        "applied_at": report.applied_at,
        "counts_by_rule": report.counts_by_rule,
    })
}

pub fn evidence_dir_size(root: &Path) -> Result<u64, StageError> {
    file_size_tree(root)
}

pub fn latest_failed_runs(root: &Path, limit: usize) -> Result<Vec<Value>, StageError> {
    let query_result = list_evidence(
        root,
        &EvidenceQuery {
            limit: 200,
            ..EvidenceQuery::default()
        },
    )?;
    let mut out = Vec::new();
    let items = query_result
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| schema_error("evidence list result missing runs array"))?;
    for item in items {
        if let Some(error) = item.get("error").and_then(Value::as_str) {
            return Err(integrity_error(format!(
                "cannot inspect recent runs: evidence summary is unreadable: {error}"
            )));
        }
        let result = item.get("result").and_then(Value::as_str).unwrap_or("");
        if matches!(
            result,
            "fail" | "error" | "timeout" | "incomplete" | "cancelled" | "not_run"
        ) {
            out.push(json!({
                "id": item.get("id"),
                "run_id": item.get("run_id"),
                "mode": item.get("mode"),
                "result": result,
                "created_at": item.get("created_at"),
                "schema": item.get("schema"),
                "trust": item.get("trust"),
            }));
            if out.len() >= limit {
                break;
            }
        }
    }
    Ok(out)
}

pub fn stale_staging_dirs(
    root: &Path,
    now_unix: u64,
    grace_secs: u64,
) -> Result<Vec<Value>, StageError> {
    let staging = root.join("staging");
    let entries = match read_dir_if_present(&staging)? {
        Some(entries) => entries,
        None => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry.path();
        if !entry_is_dir(&path)? {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| io_error(format!("stat staging entry {}: {error}", path.display())))?;
        let modified = meta
            .modified()
            .map_err(|error| io_error(format!("read staging mtime {}: {error}", path.display())))?
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| io_error(format!("read staging mtime {}: {error}", path.display())))?
            .as_secs();
        let stale = now_unix > modified.saturating_add(grace_secs);
        out.push(json!({
            "id": entry.file_name().to_string_lossy(),
            "mtime_unix": modified,
            "stale": stale,
        }));
    }
    out.sort_by(|a, b| {
        a.get("id")
            .and_then(Value::as_str)
            .cmp(&b.get("id").and_then(Value::as_str))
    });
    Ok(out)
}

/// Upper bound on bytes read from the end of a log to produce a tail.
pub const NDJSON_TAIL_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Read the tail of an NDJSON log file bounded to `max_lines`, seeking from the end so the
/// cost is independent of the log size. A tail that does not fit in
/// [`NDJSON_TAIL_MAX_BYTES`] is an error, not a silently shorter tail.
pub fn read_ndjson_tail(path: &Path, max_lines: usize) -> Result<Vec<Value>, StageError> {
    use std::io::{Read, Seek, SeekFrom};
    let wanted = max_lines.max(1);
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error(format!("read log {}: {error}", path.display()))),
    };
    let len = file
        .metadata()
        .map_err(|error| io_error(format!("stat log {}: {error}", path.display())))?
        .len();
    let mut start = len;
    let mut buffer: Vec<u8> = Vec::new();
    const CHUNK: u64 = 64 * 1024;
    loop {
        // Complete non-blank lines found so far (the first segment may be partial); blank
        // lines never count toward `wanted`.
        let complete = buffer
            .split(|byte| *byte == b'\n')
            .skip(1)
            .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
            .count();
        if start == 0 || complete >= wanted {
            break;
        }
        if len - start >= NDJSON_TAIL_MAX_BYTES {
            return Err(io_error(format!(
                "log {} tail exceeds the {NDJSON_TAIL_MAX_BYTES}-byte read bound",
                path.display()
            )));
        }
        let step = CHUNK.min(start);
        start -= step;
        file.seek(SeekFrom::Start(start))
            .map_err(|error| io_error(format!("seek log {}: {error}", path.display())))?;
        let mut chunk = vec![0u8; step as usize];
        file.read_exact(&mut chunk)
            .map_err(|error| io_error(format!("read log {}: {error}", path.display())))?;
        chunk.extend_from_slice(&buffer);
        buffer = chunk;
    }
    // The window may begin mid-line, even mid-character: drop the partial first line on raw
    // bytes before decoding.
    let complete: &[u8] = if start > 0 {
        match buffer.iter().position(|byte| *byte == b'\n') {
            Some(index) => &buffer[index + 1..],
            None => &[],
        }
    } else {
        &buffer
    };
    let text = std::str::from_utf8(complete)
        .map_err(|error| io_error(format!("read log {}: {error}", path.display())))?;
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let first = lines.len().saturating_sub(wanted);
    let mut out = Vec::new();
    for line in &lines[first..] {
        if let Ok(value) = serde_json::from_str::<Value>(line) {
            out.push(value);
        } else {
            out.push(json!({"message": line}));
        }
    }
    Ok(out)
}

/// Return the first bundle with a pending-cleanup marker, used by doctor and tests.
pub fn pending_cleanup_markers(root: &Path) -> Result<Vec<String>, StageError> {
    let mut out = Vec::new();
    let dir = root.join("pending-cleanup");
    if let Some(entries) = read_dir_if_present(&dir)? {
        for entry in entries {
            if entry_is_file(&entry.path())? {
                out.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    Ok(out)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidenceAudit {
    pub bundles: usize,
    pub bytes: u64,
    pub verified: usize,
    pub twin: usize,
    pub shadow: usize,
    pub bare: usize,
    pub composite: usize,
    pub invalid: Vec<String>,
    pub unreadable: Vec<String>,
    pub lax_permissions: Vec<String>,
    pub symlinks: Vec<String>,
}

fn audit_walk(
    root: &Path,
    path: &Path,
    bundle_roots: &BTreeSet<PathBuf>,
    in_bundle: bool,
    audit: &mut EvidenceAudit,
) {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            audit.unreadable.push(format!(
                "inspect evidence entry {}: {error}",
                path.display()
            ));
            return;
        }
    };
    if meta.file_type().is_symlink() {
        audit.symlinks.push(path.display().to_string());
        return;
    }
    // Membership is carried down the walk: O(1) per path, not a scan of every bundle root.
    let in_sealed_bundle = in_bundle || bundle_roots.contains(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if in_sealed_bundle && mode & 0o077 != 0 {
            audit_lax_push(path, mode, audit);
        }
        if meta.is_dir() {
            if (mode & 0o500) != 0o500 {
                audit.unreadable.push(format!(
                    "evidence entry {} is not readable (permission mode {mode:03o})",
                    path.display()
                ));
                return;
            }
        } else if meta.is_file() && (mode & 0o444) == 0 {
            audit.unreadable.push(format!(
                "evidence entry {} is not readable (permission mode {mode:03o})",
                path.display()
            ));
            return;
        }
    }
    if meta.is_file() {
        audit.bytes = audit.bytes.saturating_add(meta.len());
    }
    if meta.is_dir() {
        match fs::read_dir(path) {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(entry) => {
                            audit_walk(root, &entry.path(), bundle_roots, in_sealed_bundle, audit)
                        }
                        Err(error) => audit.unreadable.push(format!(
                            "read evidence directory {}: {error}",
                            path.display()
                        )),
                    }
                }
            }
            Err(error) => audit.unreadable.push(format!(
                "read evidence directory {}: {error}",
                path.display()
            )),
        }
    } else if !meta.is_file() {
        audit.unreadable.push(format!(
            "evidence entry {} is not a regular file or directory",
            path.display()
        ));
    }
    let _ = root;
}

#[cfg(unix)]
fn audit_lax_push(path: &Path, mode: u32, audit: &mut EvidenceAudit) {
    audit
        .lax_permissions
        .push(format!("{} mode={mode:o}", path.display()));
}

#[cfg(not(unix))]
fn audit_lax_push(_path: &Path, _mode: u32, _audit: &mut EvidenceAudit) {}

/// Audit one published bundle directory (cost proportional to that bundle only). Used by the
/// daemon to maintain its evidence inventory incrementally.
pub fn audit_bundle_dir(bundle_dir: &Path) -> Result<EvidenceAudit, StageError> {
    let summary = evidence_v2::bundle_summary_at(bundle_dir)?;
    let mut audit = EvidenceAudit {
        bundles: 1,
        ..EvidenceAudit::default()
    };
    match summary.mode {
        stage_core::mode::ModeId::Twin => audit.twin = 1,
        stage_core::mode::ModeId::Shadow => audit.shadow = 1,
        stage_core::mode::ModeId::Bare => audit.bare = 1,
    }
    if let Some(error) = &summary.error {
        audit
            .invalid
            .push(format!("{}: {error}", bundle_dir.display()));
    }
    let roots: BTreeSet<PathBuf> = BTreeSet::from([bundle_dir.to_path_buf()]);
    audit_walk(bundle_dir, bundle_dir, &roots, false, &mut audit);
    Ok(audit)
}

/// Cheap uncached check of the evidence tree's top-level structure (a handful of stats, never
/// proportional to the number of bundles). Returns the problems found.
pub fn evidence_top_level_problems(root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let mut candidates = vec![
        root.to_path_buf(),
        root.join("runs"),
        root.join("composites"),
        root.join("shadow"),
        root.join("staging"),
        root.join(".trash"),
    ];
    for mode in stage_core::mode::ModeId::ALL {
        candidates.push(root.join("runs").join(mode.as_str()));
    }
    for path in candidates {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => {
                if let Err(error) = fs::read_dir(&path) {
                    problems.push(format!(
                        "read evidence directory {}: {error}",
                        path.display()
                    ));
                }
            }
            Ok(_) => problems.push(format!(
                "evidence path {} is not a directory",
                path.display()
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                problems.push(format!("inspect evidence path {}: {error}", path.display()))
            }
        }
    }
    problems
}

/// Number of immediate directory entries under each `runs/<mode>` (twin, shadow, bare); a
/// readdir per mode with no per-bundle stat.
pub fn count_bundle_dirs(root: &Path) -> Result<(usize, usize, usize), StageError> {
    let mut counts = [0usize; 3];
    for (slot, mode) in counts.iter_mut().zip([
        stage_core::mode::ModeId::Twin,
        stage_core::mode::ModeId::Shadow,
        stage_core::mode::ModeId::Bare,
    ]) {
        let dir = root.join("runs").join(mode.as_str());
        match fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry
                        .map_err(|error| io_error(format!("read {}: {error}", dir.display())))?;
                    let file_type = entry.file_type().map_err(|error| {
                        io_error(format!("stat {}: {error}", entry.path().display()))
                    })?;
                    if file_type.is_dir() {
                        *slot += 1;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(format!("read {}: {error}", dir.display()))),
        }
    }
    Ok((counts[0], counts[1], counts[2]))
}

/// Read-only evidence audit used by doctor/health: scans metadata and permission readability
/// (never artifact bytes unless `deep`), reports unreadable/invalid paths explicitly, and
/// optionally performs full byte verification.
pub fn audit_evidence_tree(root: &Path, deep: bool) -> Result<EvidenceAudit, StageError> {
    let mut audit = EvidenceAudit::default();
    let bundles = evidence_v2::list_bundles(root)?;
    audit.bundles = bundles.len();
    for bundle in &bundles {
        match bundle.mode {
            stage_core::mode::ModeId::Twin => audit.twin += 1,
            stage_core::mode::ModeId::Shadow => audit.shadow += 1,
            stage_core::mode::ModeId::Bare => audit.bare += 1,
        }
        if let Some(error) = &bundle.error {
            audit
                .invalid
                .push(format!("{}: {error}", bundle.path.display()));
        }
    }
    if root.exists() {
        let bundle_roots: BTreeSet<PathBuf> =
            bundles.iter().map(|bundle| bundle.path.clone()).collect();
        audit_walk(root, root, &bundle_roots, false, &mut audit);
    }
    if deep {
        for bundle in &bundles {
            if bundle.error.is_some() {
                continue;
            }
            match evidence_v2::verify_bundle(&bundle.path) {
                Ok(_) => audit.verified = audit.verified.saturating_add(1),
                Err(error) => {
                    audit
                        .invalid
                        .push(format!("{}: {}", bundle.path.display(), error.message))
                }
            }
        }
    }
    audit.invalid.sort();
    audit.invalid.dedup();
    audit.unreadable.sort();
    audit.unreadable.dedup();
    audit.lax_permissions.sort();
    audit.lax_permissions.dedup();
    audit.symlinks.sort();
    audit.symlinks.dedup();
    Ok(audit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_and_legacy_stamp_parsers_guard_non_ascii_names() {
        let non_ascii = format!("run-{}", "\u{20ac}".repeat(8));
        assert_eq!(stamp_from_compact_run_id(&non_ascii), non_ascii);
        let legacy = "\u{20ac}".repeat(8);
        assert_eq!(legacy_stamp_from_name(&legacy), legacy);
        let short = format!("run-{}", "\u{e9}".repeat(4));
        assert_eq!(stamp_from_compact_run_id(&short), short);
        assert_eq!(
            stamp_from_compact_run_id("run-20261220T150000Z-aaaaaaaa"),
            "2026-12-20T15:00:00Z"
        );
        assert_eq!(
            legacy_stamp_from_name("20261220-150000-demo"),
            "2026-12-20T15:00:00Z"
        );
    }
}
