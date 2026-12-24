#![allow(clippy::result_large_err)]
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

use crate::store;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::{
    self, format_timestamp, parse_timestamp, BundleSummary, MeasurementsDocument, RunResult,
    VerifiedBundle, EVIDENCE_SCHEMA_VERSION,
};
use stage_core::redact::Redactor;

pub const PINS_SCHEMA_VERSION: u32 = 1;
pub const RETENTION_KEEP_COMPLETED: usize = 30;
pub const RETENTION_KEEP_FAILED: usize = 10;
pub const RETENTION_MAX_AGE_SECS: u64 = 30 * 24 * 60 * 60;
pub const RETENTION_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const RETENTION_DOCTOR_BUNDLES: usize = 10;
pub const RETENTION_STAGING_GRACE_SECS: u64 = 24 * 60 * 60;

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
        return Ok(date
            .and_hms_opt(0, 0, 0)
            .and_then(|value| value.and_utc().timestamp().try_into().ok())
            .unwrap_or(0));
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

fn compact_stamp_to_rfc3339(date: &str, time: &str) -> String {
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &date[..4],
        &date[4..6],
        &date[6..8],
        &time[..2],
        &time[2..4],
        &time[4..6]
    )
}

fn stamp_from_compact_run_id(run_id: &str) -> String {
    // run-YYYYMMDDTHHMMSSZ-xxxxxxxx -> normalized RFC3339 sortable stamp
    if let Some(rest) = run_id.strip_prefix("run-") {
        if rest.len() >= 16 {
            let date = &rest[..8];
            let time = &rest[9..15];
            if date.chars().all(|c| c.is_ascii_digit())
                && time.chars().all(|c| c.is_ascii_digit())
                && rest.as_bytes().get(8) == Some(&b'T')
            {
                return compact_stamp_to_rfc3339(date, time);
            }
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
        compact_stamp_to_rfc3339(&name[..8], &name[9..15])
    } else {
        name.to_owned()
    }
}

fn file_size_tree(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if meta.is_dir() {
        let mut total = 0u64;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                total = total.saturating_add(file_size_tree(&entry.path()));
            }
        }
        return total;
    }
    0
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
        "trust": summary.trust,
        "counts": summary.summary,
        "created_at": summary.created_at,
        "path": relative,
        "bundle_dir": relative,
    })
}

fn read_legacy_verdict(path: &Path) -> Option<Value> {
    let text = fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    if value.is_object() {
        Some(value)
    } else {
        None
    }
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
    kind: &str,
    mode: Option<&str>,
    stamp: &str,
    path: &Path,
    verdict: &Value,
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
    json!({
        "schema_version": 2,
        "schema": "v1",
        "id": id,
        "run_id": id,
        "kind": kind,
        "mode": mode,
        "result": legacy_result(verdict),
        "verified": false,
        "legacy": true,
        "trust": "local",
        "counts": null,
        "created_at": created_at,
        "stamp": stamp,
        "path": relative,
        "bundle_dir": relative,
    })
}

fn enumerate_entries(root: &Path, now_unix: u64) -> Result<Vec<IndexedEntry>, StageError> {
    let mut entries: Vec<IndexedEntry> = Vec::new();
    // v2 bundles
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
    if let Ok(dir) = fs::read_dir(&runs_dir) {
        for entry in dir.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if matches!(name.as_str(), "shadow" | "twin" | "bare" | "matrix") {
                continue;
            }
            let verdict_path = path.join("verdict.json");
            let Some(verdict) = read_legacy_verdict(&verdict_path) else {
                continue;
            };
            let stamp = legacy_stamp_from_name(&name);
            entries.push(IndexedEntry {
                key_stamp: stamp.clone(),
                id: name.clone(),
                value: legacy_summary_item(
                    root,
                    &name,
                    "twin",
                    Some("twin"),
                    &stamp,
                    &verdict_path,
                    &verdict,
                ),
                is_composite: false,
            });
        }
    }
    // legacy shadow/<stamp>-<name>/verdict.json
    let shadow_dir = root.join("shadow");
    if let Ok(dir) = fs::read_dir(&shadow_dir) {
        for entry in dir.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let verdict_path = path.join("verdict.json");
            let Some(verdict) = read_legacy_verdict(&verdict_path) else {
                continue;
            };
            let stamp = legacy_stamp_from_name(&name);
            entries.push(IndexedEntry {
                key_stamp: stamp.clone(),
                id: name.clone(),
                value: legacy_summary_item(
                    root,
                    &name,
                    "shadow",
                    Some("shadow"),
                    &stamp,
                    &verdict_path,
                    &verdict,
                ),
                is_composite: false,
            });
        }
    }
    // legacy composite-*.json at root
    if let Ok(dir) = fs::read_dir(root) {
        for entry in dir.flatten() {
            let path = entry.path();
            let Some(name) = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
            else {
                continue;
            };
            if !path.is_file() || !name.starts_with("composite-") || !name.ends_with(".json") {
                continue;
            }
            let Some(verdict) = read_legacy_verdict(&path) else {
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
                value: legacy_summary_item(root, stem, "composite", None, &stamp, &path, &verdict),
                is_composite: true,
            });
        }
    }
    let _ = now_unix;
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
        "total": filtered.len(),
        "v2": filtered.iter().filter(|item| item.get("schema").and_then(Value::as_str) == Some("v2")).count(),
        "v1": filtered.iter().filter(|item| item.get("schema").and_then(Value::as_str) == Some("v1")).count(),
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
        if path.is_dir() {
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
    if legacy_runs.is_file() {
        let verdict = read_legacy_verdict(&legacy_runs)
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
        });
    }
    let legacy_shadow = root.join("shadow").join(id).join("verdict.json");
    if legacy_shadow.is_file() {
        let verdict = read_legacy_verdict(&legacy_shadow)
            .ok_or_else(|| schema_error(format!("legacy verdict for '{id}' is not valid JSON")))?;
        return Ok(ResolvedBundle::Legacy {
            id: id.to_owned(),
            kind: String::from("shadow"),
            mode: Some(String::from("shadow")),
            verdict,
            path: legacy_shadow,
            relative: format!("shadow/{id}/verdict.json"),
        });
    }
    let legacy_composite = root.join(format!("composite-{id}.json"));
    if legacy_composite.is_file() {
        let verdict = read_legacy_verdict(&legacy_composite)
            .ok_or_else(|| schema_error(format!("legacy composite '{id}' is not valid JSON")))?;
        return Ok(ResolvedBundle::Legacy {
            id: id.to_owned(),
            kind: String::from("composite"),
            mode: None,
            verdict,
            path: legacy_composite,
            relative: format!("composite-{id}.json"),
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
        Err(error) => return Err(io_error(format!("read events.ndjson: {error}"))),
    };
    let mut events = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        events.push(
            serde_json::from_str(trimmed)
                .map_err(|error| schema_error(format!("events.ndjson line: {error}")))?,
        );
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
                        let text = fs::read_to_string(verified.path.join("cleanup.json"))
                            .map_err(|error| io_error(format!("read cleanup.json: {error}")))?;
                        let value: Value = serde_json::from_str(&text)
                            .map_err(|error| schema_error(format!("cleanup.json: {error}")))?;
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
                                "legacy": true,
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
                        let manifest = read_legacy_verdict(&path.with_file_name("manifest.json"))
                            .unwrap_or_else(|| json!({"schema_version": 1, "artifacts": []}));
                        map.insert(String::from("artifacts"), manifest);
                    }
                    "measurements" => {
                        let doc = read_legacy_verdict(&path.with_file_name("measurements.json"))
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
                        let cleanup = read_legacy_verdict(&path.with_file_name("cleanup.json"))
                            .unwrap_or(Value::Null);
                        map.insert(String::from("cleanup"), cleanup);
                    }
                    _ => {}
                }
            }
            Ok(json!({
                "schema_version": 2,
                "schema": "v1",
                "id": id,
                "run_id": id,
                "kind": kind,
                "mode": mode,
                "result": legacy_result(&verdict),
                "verified": false,
                "legacy": true,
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
            let integrity_files = fs::read_to_string(verified.path.join("integrity.json"))
                .ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .and_then(|value| value.get("files").and_then(Value::as_array).map(Vec::len))
                .unwrap_or(0);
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
            ..
        } => {
            // Legacy v1 has no integrity manifest; readable, but never claimed sealed/verified.
            Ok(json!({
                "schema_version": 2,
                "schema": "v1",
                "id": id,
                "run_id": id,
                "kind": kind,
                "mode": mode,
                "verified": false,
                "legacy": true,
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
                        "artifact '{}' is missing or unreadable: {error}",
                        artifact.path
                    ))
                })?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(integrity_error(format!(
                        "artifact '{}' is not a regular file",
                        artifact.path
                    )));
                }
                let (bytes, sha256) = rehash_file(&path)?;
                let matches = bytes == artifact.bytes && sha256 == artifact.sha256;
                if verify && !matches {
                    return Err(integrity_error(format!(
                        "artifact '{}' failed rehash verification",
                        artifact.path
                    ))
                    .with_details(json!({
                        "path": artifact.path,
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
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PinsFile::default())
        }
        Err(error) => return Err(io_error(format!("read pins.json: {error}"))),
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
    let mut sorted = pins.clone();
    sorted.pins.sort_by(|a, b| a.run_id.cmp(&b.run_id));
    sorted.pins.dedup_by(|a, b| a.run_id == b.run_id);
    let mut text = serde_json::to_string_pretty(&sorted)
        .map_err(|error| schema_error(format!("serialize pins.json: {error}")))?;
    text.push('\n');
    let path = pins_path(root);
    store::write_atomic_private(&path, text.as_bytes(), 0o600)
}

fn parse_until(until: &str) -> Result<u64, StageError> {
    let trimmed = until.trim();
    if let Some(stamp) = parse_timestamp(trimmed) {
        return Ok(stamp);
    }
    if let Ok(date) = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        return Ok(date
            .and_hms_opt(23, 59, 59)
            .and_then(|value| value.and_utc().timestamp().try_into().ok())
            .unwrap_or(0));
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
    // Confirm the target exists (v2 or legacy readable bundle).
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

fn candidate_size(path: &Path) -> u64 {
    file_size_tree(path)
}

fn composite_references_excluding(
    root: &Path,
    removed_composites: &BTreeSet<String>,
) -> BTreeSet<String> {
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
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("composite-") && name.ends_with(".json") {
                let stem = name
                    .trim_start_matches("composite-")
                    .trim_end_matches(".json")
                    .to_owned();
                if let Some(value) = read_legacy_verdict(&entry.path()) {
                    consider(&stem, &value);
                }
            }
        }
    }
    let composites_dir = root.join("composites");
    if let Ok(entries) = fs::read_dir(&composites_dir) {
        for entry in entries.flatten() {
            if entry.path().extension().and_then(|ext| ext.to_str()) == Some("json") {
                let stem = entry
                    .path()
                    .file_stem()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if let Some(value) = read_legacy_verdict(&entry.path()) {
                    consider(&stem, &value);
                }
            }
        }
    }
    refs
}

fn pending_cleanup_ids(root: &Path) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(root.join("pending-cleanup")) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                if let Some(stem) = path.file_stem().and_then(|value| value.to_str()) {
                    ids.insert(stem.to_owned());
                }
                if let Ok(text) = fs::read_to_string(&path) {
                    if let Ok(value) = serde_json::from_str::<Value>(&text) {
                        if let Some(run_id) = value.get("run_id").and_then(Value::as_str) {
                            ids.insert(run_id.to_owned());
                        }
                    }
                }
            }
        }
    }
    ids
}

fn collect_candidates(root: &Path, kind: Option<&str>) -> Result<Vec<Candidate>, StageError> {
    let mut candidates = Vec::new();
    // v2 bundles
    let summaries = evidence_v2::list_bundles(root)?;
    for summary in summaries {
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
            .unwrap_or_else(|| {
                let stamp = stamp_from_compact_run_id(&summary.run_id);
                parse_timestamp(&stamp).unwrap_or(0)
            });
        candidates.push(Candidate {
            id: summary.run_id,
            kind: entry_kind,
            mode: Some(summary.mode.as_str().to_owned()),
            result: summary.result.map(|value| value.as_str().to_owned()),
            bytes: candidate_size(&summary.path),
            created_unix,
            path: summary.path,
            is_composite: false,
        });
    }
    // legacy runs and shadow dirs
    for (dir_path, dir_kind, mode) in [
        (root.join("runs"), "twin", Some("twin")),
        (root.join("shadow"), "shadow", Some("shadow")),
    ] {
        if let Ok(dir) = fs::read_dir(&dir_path) {
            for entry in dir.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if dir_kind == "twin"
                    && matches!(name.as_str(), "shadow" | "twin" | "bare" | "matrix")
                {
                    continue;
                }
                if !path.join("verdict.json").is_file() {
                    continue;
                }
                let include_legacy = match kind {
                    None => false,
                    Some(filter) => filter == "all" || filter == "legacy" || filter == dir_kind,
                };
                if !include_legacy {
                    continue;
                }
                let verdict =
                    read_legacy_verdict(&path.join("verdict.json")).unwrap_or(Value::Null);
                let created_unix = parse_timestamp(&legacy_stamp_from_name(&name)).unwrap_or(0);
                let result = legacy_result(&verdict).map(str::to_owned);
                candidates.push(Candidate {
                    id: name,
                    kind: dir_kind.to_owned(),
                    mode: mode.map(str::to_owned),
                    result,
                    bytes: candidate_size(&path),
                    created_unix,
                    path,
                    is_composite: false,
                });
            }
        }
    }
    // legacy composites
    if let Ok(dir) = fs::read_dir(root) {
        for entry in dir.flatten() {
            let path = entry.path();
            let Some(name) = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
            else {
                continue;
            };
            if !path.is_file() || !name.starts_with("composite-") || !name.ends_with(".json") {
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
            let verdict = read_legacy_verdict(&path).unwrap_or(Value::Null);
            candidates.push(Candidate {
                id: stem.clone(),
                kind: String::from("composite"),
                mode: None,
                result: legacy_result(&verdict).map(str::to_owned),
                bytes: candidate_size(&path),
                created_unix: parse_timestamp(&legacy_stamp_from_name(&stem)).unwrap_or(0),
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
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let mut next = existing;
    next.push_str(
        &serde_json::to_string(entry)
            .map_err(|error| schema_error(format!("serialize prune tombstone: {error}")))?,
    );
    next.push('\n');
    store::write_atomic_private(&path, next.as_bytes(), 0o600)
}

fn clean_trash(root: &Path) -> Result<usize, StageError> {
    let trash = root.join(".trash");
    let entries = match fs::read_dir(&trash) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(io_error(format!("read evidence trash: {error}"))),
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    let mut cleaned = 0usize;
    for path in paths {
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| io_error(format!("stat evidence trash entry: {error}")))?;
        if meta.is_dir() {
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

fn prune_one(root: &Path, candidate: &Candidate) -> Result<(), StageError> {
    let trash_dir = root.join(".trash");
    store::ensure_private_dir(&trash_dir)?;
    let mut name = trash_name(&candidate.kind, &candidate.id);
    let mut target = trash_dir.join(&name);
    let mut suffix = 0u32;
    while target.exists() {
        suffix = suffix.saturating_add(1);
        name = format!("{}-{suffix}", trash_name(&candidate.kind, &candidate.id));
        target = trash_dir.join(&name);
    }
    let was_dir = candidate.path.is_dir();
    if was_dir {
        store::make_tree_writable(&candidate.path)?;
    }
    store::rename_file(&candidate.path, &target)?;
    if was_dir {
        store::remove_dir_all_if_exists(&target)?;
    } else {
        store::remove_file_if_exists(&target)?;
    }
    Ok(())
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
    let cleanup_ids = pending_cleanup_ids(root);
    let candidates = collect_candidates(root, options.kind.as_deref())?;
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
    let remaining_refs = composite_references_excluding(root, &composite_selected_ids);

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
    if !options.dry_run {
        trash_cleaned = clean_trash(root)?;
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
            prune_one(root, candidate)?;
            append_tombstone(root, &tombstone)?;
        }
        // Remove expired pins and write control metadata.
        if !expired_pins.is_empty() {
            pins.pins.retain(|pin| !expired_pins.contains(&pin.run_id));
            write_pins(root, &pins)?;
        }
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

pub fn prune_doctor_bundles(root: &Path, keep: usize) -> Result<usize, StageError> {
    let dir = root.join("doctor-bundles");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(io_error(format!("read doctor bundles: {error}"))),
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .map(|name| name.to_string_lossy().ends_with(".stage-diag.tar.gz"))
                    .unwrap_or(false)
        })
        .collect();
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
    if !root.exists() {
        store::ensure_private_dir(root)?;
        fixes.push(json!({"action": "ensure_evidence_root", "path": "evidence"}));
    }
    let trash_cleaned = clean_trash(root)?;
    if trash_cleaned > 0 {
        fixes.push(json!({"action": "clean_evidence_trash", "count": trash_cleaned}));
    }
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
    let removed = prune_doctor_bundles(root, RETENTION_DOCTOR_BUNDLES)?;
    if removed > 0 {
        fixes.push(json!({"action": "prune_doctor_bundles", "count": removed}));
    }
    Ok(fixes)
}

/// Stable timestamp derived from retained evidence metadata for deterministic diagnostic bundles.
pub fn deterministic_evidence_timestamp(root: &Path) -> u64 {
    let mut latest = 0u64;
    if let Ok(bundles) = evidence_v2::list_bundles(root) {
        for bundle in bundles {
            if let Some(stamp) = bundle.created_at.as_deref().and_then(parse_timestamp) {
                latest = latest.max(stamp);
            }
        }
    }
    latest
}

/// Compute a deterministic doctor JSON value with a redaction report for the bundle.
pub type DiagnosticEntries = Vec<(String, Vec<u8>)>;

pub fn doctor_bundle_entries(
    report: &Value,
    redactor: &Redactor,
    now_unix: u64,
    log_tail: Vec<Value>,
) -> Result<(DiagnosticEntries, u64), StageError> {
    let (scrubbed_report, report_counts) = redactor.scrub_with_report(report, now_unix);
    let mut counts = report_counts.counts_by_rule;
    let mut doctor_text = serde_json::to_string_pretty(&scrubbed_report)
        .map_err(|error| schema_error(format!("serialize doctor.json: {error}")))?;
    doctor_text.push('\n');
    let mut entries = vec![(String::from("doctor.json"), doctor_text.into_bytes())];
    if !log_tail.is_empty() {
        let (scrubbed_logs, local) = redactor.scrub_with_report(&Value::Array(log_tail), now_unix);
        for (key, value) in local.counts_by_rule {
            *counts.entry(key).or_insert(0) += value;
        }
        let mut log_text = String::new();
        if let Value::Array(items) = scrubbed_logs {
            for item in items {
                log_text.push_str(&serde_json::to_string(&item).map_err(|error| {
                    schema_error(format!("serialize doctor log tail: {error}"))
                })?);
                log_text.push('\n');
            }
        }
        entries.push((
            String::from("logs/daemon.tail.ndjson"),
            log_text.into_bytes(),
        ));
    }
    let redaction = json!({
        "schema_version": 2,
        "kind": "redaction",
        "rules_version": stage_core::redact::REDACTION_RULES_VERSION,
        "applied_at": now_unix,
        "counts_by_rule": counts,
    });
    let mut redaction_text = serde_json::to_string_pretty(&redaction)
        .map_err(|error| schema_error(format!("serialize redaction.json: {error}")))?;
    redaction_text.push('\n');
    entries.push((String::from("redaction.json"), redaction_text.into_bytes()));
    entries.sort_by(|a, b| a.0.cmp(&b.0));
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

pub fn evidence_dir_size(root: &Path) -> u64 {
    file_size_tree(root)
}

pub fn latest_failed_runs(root: &Path, limit: usize) -> Vec<Value> {
    let Ok(query_result) = list_evidence(
        root,
        &EvidenceQuery {
            limit: 200,
            ..EvidenceQuery::default()
        },
    ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(items) = query_result.get("runs").and_then(Value::as_array) else {
        return out;
    };
    for item in items {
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
    out
}

pub fn stale_staging_dirs(root: &Path, now_unix: u64, grace_secs: u64) -> Vec<Value> {
    let staging = root.join("staging");
    let Ok(entries) = fs::read_dir(&staging) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let modified = meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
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
    out
}

/// Read the tail of an NDJSON log file bounded to `max_lines`.
pub fn read_ndjson_tail(path: &Path, max_lines: usize) -> Result<Vec<Value>, StageError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error(format!("read log {}: {error}", path.display()))),
    };
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let start = lines.len().saturating_sub(max_lines.max(1));
    let mut out = Vec::new();
    for line in &lines[start..] {
        if let Ok(value) = serde_json::from_str::<Value>(line) {
            out.push(value);
        } else {
            out.push(json!({"message": line}));
        }
    }
    Ok(out)
}

/// Return the first bundle with a pending-cleanup marker, used by doctor and tests.
pub fn pending_cleanup_markers(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(root.join("pending-cleanup")) {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                out.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    out
}

pub fn schema_version() -> u32 {
    EVIDENCE_SCHEMA_VERSION
}
