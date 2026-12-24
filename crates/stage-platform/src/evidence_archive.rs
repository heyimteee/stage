#![allow(clippy::result_large_err)]
//! Deterministic redacted evidence export/import and doctor diagnostic archives.
//!
//! Archives are uncompressed deterministic POSIX ustar files wrapped in a gzip stream
//! with mtime 0. All writes go through `evidence_v2` durable primitives.

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::{
    self, format_run_id, format_timestamp, parse_timestamp, verify_bundle, ArtifactManifest,
    ArtifactPrivacy, ImportRecord, RunRecord, EVIDENCE_SCHEMA_VERSION,
};
use stage_core::redact::{RedactionReport, Redactor, REDACTION_RULES_VERSION};

use crate::store;

pub const EXPORT_SCHEMA_VERSION: u32 = 2;
pub const EXPORT_MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
pub const EXPORT_MAX_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
pub const EXPORT_MAX_FILES: usize = 2048;
pub const EXPORT_MAX_EVENTS_DEFAULT: usize = 50;

fn archive_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Report, message.into())
}

fn config_error(message: impl Into<String>) -> StageError {
    archive_error(ErrorCode::RequestInvalid, message)
}

fn schema_error(message: impl Into<String>) -> StageError {
    archive_error(ErrorCode::HarnessEvidenceSchemaInvalid, message)
}

fn integrity_error(message: impl Into<String>) -> StageError {
    archive_error(ErrorCode::HarnessEvidenceIntegrityFailed, message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Bundle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOptions {
    pub format: ExportFormat,
    pub include_logs: bool,
    pub include_artifacts: bool,
    pub include_visual: bool,
    pub include_events: usize,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            format: ExportFormat::Bundle,
            include_logs: false,
            include_artifacts: false,
            include_visual: false,
            include_events: EXPORT_MAX_EVENTS_DEFAULT,
        }
    }
}

fn safe_relative(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\0')
        || path.contains('\\')
        || path.ends_with('/')
    {
        return false;
    }
    let candidate = Path::new(path);
    let mut count = 0usize;
    for component in candidate.components() {
        match component {
            std::path::Component::Normal(_) => count += 1,
            _ => return false,
        }
    }
    count > 0
}

fn is_text_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".json", ".ndjson", ".jsonl", ".log", ".txt", ".yaml", ".yml", ".md", ".sh", ".csv",
        ".xml", ".html", ".toml",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix))
}

fn redact_json_file(redactor: &Redactor, bytes: &[u8]) -> (Vec<u8>, BTreeMap<String, u64>) {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(value) => {
            let (scrubbed, report) = redactor.scrub_with_report(&value, 0);
            let mut text =
                serde_json::to_string_pretty(&scrubbed).unwrap_or_else(|_| "null".into());
            text.push('\n');
            (text.into_bytes(), report.counts_by_rule)
        }
        Err(_) => {
            let text = String::from_utf8_lossy(bytes);
            let (scrubbed, counts) = redactor.scrub_str_counted(&text);
            (scrubbed.into_bytes(), counts)
        }
    }
}

fn redact_text_file(redactor: &Redactor, bytes: &[u8]) -> (Vec<u8>, BTreeMap<String, u64>) {
    let text = String::from_utf8_lossy(bytes);
    let (scrubbed, counts) = redactor.scrub_str_counted(&text);
    (scrubbed.into_bytes(), counts)
}

fn merge_counts(target: &mut BTreeMap<String, u64>, source: BTreeMap<String, u64>) {
    for (key, value) in source {
        *target.entry(key).or_insert(0) += value;
    }
}

fn tar_header(path: &str, size: u64) -> Result<[u8; 512], StageError> {
    if path.len() > 255 || !safe_relative(path) {
        return Err(config_error(format!("invalid archive path '{path}'")));
    }
    let (prefix, name) = if path.len() <= 100 {
        ("", path)
    } else {
        let split = path
            .rfind('/')
            .ok_or_else(|| config_error(format!("archive path has no split point: '{path}'")))?;
        let prefix = &path[..split];
        let name = &path[split + 1..];
        if prefix.len() > 155 || name.len() > 100 {
            return Err(config_error(format!("archive path too long: '{path}'")));
        }
        (prefix, name)
    };
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_text = format!("{size:011o}\0");
    header[124..136].copy_from_slice(size_text.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[329..337].copy_from_slice(b"0000000\0");
    header[337..345].copy_from_slice(b"0000000\0");
    let prefix_bytes = prefix.as_bytes();
    header[345..345 + prefix_bytes.len()].copy_from_slice(prefix_bytes);
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let checksum_text = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum_text.as_bytes());
    Ok(header)
}

/// Produce a deterministic tar byte stream for sorted `(path, bytes)` entries.
pub fn deterministic_tar(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, StageError> {
    let mut sorted: Vec<&(String, Vec<u8>)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (path, bytes) in sorted {
        if !seen.insert(path.as_str()) {
            return Err(config_error(format!("duplicate archive path '{path}'")));
        }
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        out.extend_from_slice(&tar_header(path, size)?);
        out.extend_from_slice(bytes);
        let pad = (512 - (bytes.len() % 512)) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    Ok(out)
}

/// Wrap tar bytes deterministically in gzip (mtime 0, fixed header).
pub fn deterministic_gzip(tar: &[u8]) -> Result<Vec<u8>, StageError> {
    let mut encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(tar)
        .map_err(|error| archive_error(ErrorCode::HostIoError, format!("gzip write: {error}")))?;
    encoder
        .finish()
        .map_err(|error| archive_error(ErrorCode::HostIoError, format!("gzip finish: {error}")))
}

pub fn deterministic_tar_gz(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, StageError> {
    deterministic_gzip(&deterministic_tar(entries)?)
}

/// Parse an uncompressed tar stream safely, bounded by file count and total size.
pub fn parse_tar(tar: &[u8]) -> Result<Vec<(String, Vec<u8>)>, StageError> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    let mut seen = BTreeSet::new();
    let mut total: u64 = 0;
    while offset + 512 <= tar.len() {
        let header = &tar[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let name_raw = &header[..100];
        let name_end = name_raw
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(name_raw.len());
        let name = std::str::from_utf8(&name_raw[..name_end])
            .map_err(|_| schema_error("archive path is not UTF-8"))?;
        let prefix_raw = &header[345..500];
        let prefix_end = prefix_raw
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(prefix_raw.len());
        let prefix = std::str::from_utf8(&prefix_raw[..prefix_end])
            .map_err(|_| schema_error("archive prefix is not UTF-8"))?;
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        if !safe_relative(&path) {
            return Err(integrity_error(format!(
                "archive contains invalid path '{path}'"
            )));
        }
        let stored_checksum = std::str::from_utf8(&header[148..156])
            .map_err(|_| integrity_error("archive checksum is not ASCII"))?;
        let stored_checksum = u32::from_str_radix(
            stored_checksum.trim_matches(|c: char| c == '\0' || c == ' '),
            8,
        )
        .map_err(|_| integrity_error("archive header checksum is malformed"))?;
        let mut header_for_sum = header.to_vec();
        for byte in &mut header_for_sum[148..156] {
            *byte = b' ';
        }
        let actual_checksum: u32 = header_for_sum.iter().map(|byte| u32::from(*byte)).sum();
        if actual_checksum != stored_checksum {
            return Err(integrity_error(format!(
                "archive header checksum mismatch for '{path}'"
            )));
        }
        let typeflag = header[156];
        if !matches!(typeflag, b'0' | 0) {
            return Err(integrity_error(format!(
                "archive entry '{path}' is not a regular file"
            )));
        }
        let size_text = std::str::from_utf8(&header[124..136])
            .map_err(|_| integrity_error("archive size is not ASCII"))?;
        let size = u64::from_str_radix(size_text.trim_matches(|c: char| c == '\0' || c == ' '), 8)
            .map_err(|_| integrity_error("archive entry size is malformed"))?;
        if size > EXPORT_MAX_DECOMPRESSED_BYTES {
            return Err(integrity_error(
                "archive entry exceeds decompressed size limit",
            ));
        }
        total = total.saturating_add(size);
        if total > EXPORT_MAX_DECOMPRESSED_BYTES {
            return Err(integrity_error("archive exceeds decompressed size limit"));
        }
        if entries.len() >= EXPORT_MAX_FILES {
            return Err(integrity_error("archive exceeds file count limit"));
        }
        if !seen.insert(path.clone()) {
            return Err(integrity_error(format!(
                "archive contains duplicate path '{path}'"
            )));
        }
        offset += 512;
        let size_usize = usize::try_from(size)
            .map_err(|_| integrity_error("archive entry size does not fit memory"))?;
        if offset + size_usize > tar.len() {
            return Err(integrity_error(format!(
                "archive entry '{path}' is truncated"
            )));
        }
        entries.push((path, tar[offset..offset + size_usize].to_vec()));
        offset += size_usize;
        let pad = (512 - (size_usize % 512)) % 512;
        if offset + pad > tar.len() {
            return Err(integrity_error("archive padding is truncated"));
        }
        offset += pad;
    }
    Ok(entries)
}

/// Read a gzip tar archive with hard input and decompressed size bounds.
pub fn read_tar_gz(path: &Path) -> Result<Vec<(String, Vec<u8>)>, StageError> {
    let metadata = fs::metadata(path).map_err(|error| {
        archive_error(
            ErrorCode::ConfigBundleMissing,
            format!("read archive {}: {error}", path.display()),
        )
    })?;
    if metadata.len() > EXPORT_MAX_ARCHIVE_BYTES {
        return Err(integrity_error(format!(
            "archive exceeds size limit of {EXPORT_MAX_ARCHIVE_BYTES} bytes"
        )));
    }
    let file = fs::File::open(path).map_err(|error| {
        archive_error(
            ErrorCode::ConfigBundleMissing,
            format!("open archive {}: {error}", path.display()),
        )
    })?;
    let mut decoder = flate2::read::GzDecoder::new(file);
    let mut out = Vec::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = decoder
            .read(&mut buffer)
            .map_err(|error| integrity_error(format!("archive gzip is invalid: {error}")))?;
        if read == 0 {
            break;
        }
        out.extend_from_slice(&buffer[..read]);
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > EXPORT_MAX_DECOMPRESSED_BYTES {
            return Err(integrity_error(
                "archive decompressed data exceeds size limit",
            ));
        }
    }
    parse_tar(&out)
}

fn collect_bundle_files(
    bundle_dir: &Path,
    relative: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), StageError> {
    let dir = bundle_dir.join(relative);
    let entries = fs::read_dir(&dir)
        .map_err(|error| integrity_error(format!("read bundle directory: {error}")))?;
    let mut names: Vec<String> = entries
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        let child_rel = if relative.is_empty() {
            name
        } else {
            format!("{relative}/{name}")
        };
        let path = bundle_dir.join(&child_rel);
        let meta = fs::symlink_metadata(&path)
            .map_err(|error| integrity_error(format!("stat bundle file: {error}")))?;
        if meta.file_type().is_symlink() {
            return Err(integrity_error(format!(
                "bundle contains symlink '{child_rel}'"
            )));
        }
        if meta.is_dir() {
            collect_bundle_files(bundle_dir, &child_rel, out)?;
        } else if meta.is_file() {
            let bytes = fs::read(&path)
                .map_err(|error| integrity_error(format!("read bundle file: {error}")))?;
            out.insert(child_rel, bytes);
        }
    }
    Ok(())
}

fn export_id_for(run_id: &str, options: &ExportOptions) -> String {
    let seed = format!(
        "{}|logs={}|artifacts={}|visual={}|events={}",
        run_id,
        options.include_logs,
        options.include_artifacts,
        options.include_visual,
        options.include_events
    );
    format!("export-{}", &evidence_v2::sha256_hex(seed.as_bytes())[..16])
}

/// Build the deterministic redacted schema-v2 export archive bytes for a sealed v2 bundle.
pub fn build_export_archive(
    evidence_root: &Path,
    run_id: &str,
    options: &ExportOptions,
    redactor: &Redactor,
    now_unix: u64,
) -> Result<(Vec<u8>, Value), StageError> {
    let verified = find_v2_bundle(evidence_root, run_id)?;
    let bundle_dir = verified.path.clone();
    let mut files = BTreeMap::new();
    collect_bundle_files(&bundle_dir, "", &mut files)?;
    let original_run_id = verified.run_id.clone();
    let mode = verified.mode.as_str().to_owned();
    let source_timestamp = verified
        .run
        .ended_at
        .as_deref()
        .and_then(parse_timestamp)
        .or_else(|| verified.run.started_at.as_deref().and_then(parse_timestamp))
        .or_else(|| parse_timestamp(&verified.run.created_at))
        .unwrap_or(now_unix);
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();

    // Decide which bundle files travel in the export.
    let artifacts_manifest: ArtifactManifest = files
        .get("artifacts/manifest.json")
        .and_then(|bytes| serde_json::from_slice(bytes).ok())
        .unwrap_or_else(|| ArtifactManifest::new(&original_run_id, Vec::new()));
    let include_artifact = |artifact: &evidence_v2::ArtifactRecord| -> bool {
        match artifact.privacy_class {
            ArtifactPrivacy::SensitiveVisual => options.include_visual,
            ArtifactPrivacy::Public | ArtifactPrivacy::LocalRestricted => options.include_artifacts,
        }
    };
    let kept_artifact_ids: BTreeSet<String> = artifacts_manifest
        .artifacts
        .iter()
        .filter(|artifact| include_artifact(artifact))
        .map(|artifact| artifact.artifact_id.clone())
        .collect();
    let kept_artifact_paths: BTreeSet<String> = artifacts_manifest
        .artifacts
        .iter()
        .filter(|artifact| kept_artifact_ids.contains(&artifact.artifact_id))
        .map(|artifact| artifact.path.clone())
        .collect();
    let filtered_manifest = ArtifactManifest::new(
        &original_run_id,
        artifacts_manifest
            .artifacts
            .iter()
            .filter(|artifact| kept_artifact_ids.contains(&artifact.artifact_id))
            .cloned()
            .collect(),
    );

    let mut bundle_entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut events_tail: Vec<Value> = Vec::new();
    let mut all_events: Vec<Value> = Vec::new();
    if let Some(events_bytes) = files.get("events.ndjson") {
        for line in String::from_utf8_lossy(events_bytes).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
                all_events.push(value);
            }
        }
    }
    let keep_events = options.include_events.min(all_events.len());
    if keep_events > 0 {
        events_tail = all_events[all_events.len() - keep_events..].to_vec();
    }

    for (relative, bytes) in files {
        if relative == "integrity.json" || relative == "import.json" {
            continue;
        }
        if relative == "artifacts/manifest.json" {
            let (scrubbed, local) = redact_json_file(
                redactor,
                &serde_json::to_vec(&filtered_manifest).unwrap_or_default(),
            );
            merge_counts(&mut counts, local);
            bundle_entries.insert(relative, scrubbed);
            continue;
        }
        if relative == "events.ndjson" {
            continue;
        }
        if relative.starts_with("artifacts/") {
            if !kept_artifact_paths.contains(&relative) {
                continue;
            }
            let is_text = is_text_path(&relative);
            let bytes = if is_text {
                let (scrubbed, local) = redact_text_file(redactor, &bytes);
                merge_counts(&mut counts, local);
                scrubbed
            } else {
                bytes
            };
            bundle_entries.insert(relative, bytes);
            continue;
        }
        if relative.starts_with("screenshots/") || relative.starts_with("video/") {
            if !options.include_visual || !kept_artifact_paths.contains(&relative) {
                continue;
            }
            let is_text = is_text_path(&relative);
            let bytes = if is_text {
                let (scrubbed, local) = redact_text_file(redactor, &bytes);
                merge_counts(&mut counts, local);
                scrubbed
            } else {
                bytes
            };
            bundle_entries.insert(relative, bytes);
            continue;
        }
        if relative.starts_with("logs/") && !options.include_logs {
            continue;
        }
        let is_json = relative.ends_with(".json");
        let is_text = is_json || is_text_path(&relative);
        if is_text {
            let (scrubbed, local) = if is_json {
                redact_json_file(redactor, &bytes)
            } else {
                redact_text_file(redactor, &bytes)
            };
            merge_counts(&mut counts, local);
            bundle_entries.insert(relative, scrubbed);
        } else {
            // Non-text diagnostic/binary files are not shareable unless they are
            // explicitly included artifacts; omit unknown binaries by default.
            if relative.starts_with("diagnostics/") {
                let (scrubbed, local) = redact_text_file(redactor, &bytes);
                merge_counts(&mut counts, local);
                bundle_entries.insert(relative, scrubbed);
            }
        }
    }

    // Re-serialize redacted events tail (redacting each JSON value).
    let mut events_text = String::new();
    for value in &events_tail {
        let (scrubbed, local) = redactor.scrub_with_report(value, 0);
        merge_counts(&mut counts, local.counts_by_rule);
        let line = serde_json::to_string(&scrubbed)
            .map_err(|error| schema_error(format!("serialize exported event: {error}")))?;
        events_text.push_str(&line);
        events_text.push('\n');
    }
    if !bundle_entries.contains_key("events.ndjson") {
        bundle_entries.insert(String::from("events.ndjson"), events_text.into_bytes());
    }
    // Ensure run.json still references the canonical files but drops a stale measurements ref
    // if the measurements file was omitted (it is always a text file and included when present).
    // Also scrub and update source hashes in export metadata.
    let export_id = export_id_for(&original_run_id, options);
    let redaction_report = RedactionReport {
        rules_version: REDACTION_RULES_VERSION,
        applied_at: source_timestamp,
        counts_by_rule: counts.clone(),
    };
    let export_json = json!({
        "schema_version": EXPORT_SCHEMA_VERSION,
        "kind": "stage.evidence.export",
        "export_id": export_id,
        "exported_at_unix": source_timestamp,
        "source": {
            "run_id": original_run_id,
            "mode": mode,
            "schema": "v2",
            "source_hashes": verified.artifacts.as_ref().map(|manifest| json!({"artifacts": manifest.artifacts.len()})).unwrap_or(Value::Null),
            "integrity_algorithm": "sha256",
            "imported": verified.import.is_some(),
        },
        "selection": {
            "include_logs": options.include_logs,
            "include_artifacts": options.include_artifacts,
            "include_visual": options.include_visual,
            "include_events": options.include_events,
            "events_included": events_tail.len(),
            "artifacts_included": kept_artifact_ids.len(),
        },
        "redaction": redaction_report,
        "trust": "exported",
        "rules_version": REDACTION_RULES_VERSION,
    });

    let mut archive_files: Vec<(String, Vec<u8>)> = Vec::new();
    archive_files.push((
        String::from("export.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&export_json).unwrap_or_else(|_| "{}".into())
        )
        .into_bytes(),
    ));
    archive_files.push((
        String::from("redaction.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&json!({
                "schema_version": EXPORT_SCHEMA_VERSION,
                "kind": "redaction",
                "rules_version": REDACTION_RULES_VERSION,
                "applied_at": source_timestamp,
                "counts_by_rule": counts,
            }))
            .unwrap_or_else(|_| "{}".into())
        )
        .into_bytes(),
    ));
    let mut manifest_entries = Vec::new();
    for (relative, bytes) in &bundle_entries {
        let archive_path = format!("bundle/{relative}");
        manifest_entries.push(json!({
            "path": archive_path,
            "bytes": bytes.len(),
            "sha256": evidence_v2::sha256_hex(bytes),
        }));
        archive_files.push((archive_path, bytes.clone()));
    }
    manifest_entries.push(json!({
        "path": "export.json",
        "bytes": archive_files[0].1.len(),
        "sha256": evidence_v2::sha256_hex(&archive_files[0].1),
    }));
    manifest_entries.push(json!({
        "path": "redaction.json",
        "bytes": archive_files[1].1.len(),
        "sha256": evidence_v2::sha256_hex(&archive_files[1].1),
    }));
    manifest_entries.sort_by(|a, b| {
        a.get("path")
            .and_then(Value::as_str)
            .cmp(&b.get("path").and_then(Value::as_str))
    });
    let manifest = json!({
        "schema_version": EXPORT_SCHEMA_VERSION,
        "kind": "stage.evidence.export_manifest",
        "export_id": export_id,
        "algorithm": "sha256",
        "files": manifest_entries,
    });
    archive_files.push((
        String::from("EXPORT-MANIFEST.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&manifest).unwrap_or_else(|_| "{}".into())
        )
        .into_bytes(),
    ));
    let bytes = deterministic_tar_gz(&archive_files)?;
    Ok((bytes, export_json))
}

fn find_v2_bundle(
    evidence_root: &Path,
    run_id: &str,
) -> Result<evidence_v2::VerifiedBundle, StageError> {
    let id = if run_id == "latest" {
        let mut bundles = evidence_v2::list_bundles(evidence_root)?;
        bundles.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.run_id.cmp(&a.run_id))
        });
        let Some(first) = bundles.into_iter().find(|item| item.verified) else {
            return Err(archive_error(
                ErrorCode::ConfigBundleMissing,
                "no sealed evidence bundle found",
            ));
        };
        first.run_id
    } else {
        run_id.to_owned()
    };
    let mut candidates = Vec::new();
    for mode in stage_core_mode_all() {
        let path = evidence_root.join("runs").join(mode.as_str()).join(&id);
        if path.is_dir() {
            candidates.push(path);
        }
    }
    let path = candidates.into_iter().next().ok_or_else(|| {
        archive_error(
            ErrorCode::ConfigBundleMissing,
            format!("evidence bundle '{id}' was not found"),
        )
    })?;
    verify_bundle(&path)
}

fn stage_core_mode_all() -> [stage_core::mode::ModeId; 3] {
    [
        stage_core::mode::ModeId::Shadow,
        stage_core::mode::ModeId::Twin,
        stage_core::mode::ModeId::Bare,
    ]
}

pub fn default_redactor() -> Redactor {
    Redactor::from_env()
}

/// Write deterministic redacted export bytes atomically to `out`.
pub fn write_export_file(
    evidence_root: &Path,
    run_id: &str,
    out: &Path,
    options: &ExportOptions,
    redactor: &Redactor,
    now_unix: u64,
) -> Result<Value, StageError> {
    let (bytes, export_json) =
        build_export_archive(evidence_root, run_id, options, redactor, now_unix)?;
    store::write_atomic_user(out, &bytes)?;
    Ok(export_json)
}

fn parse_import_run_id(now_unix: u64, archive_hash: &str, attempt: u32) -> String {
    let seed = format!("{archive_hash}-{now_unix}-{attempt}");
    format_run_id(now_unix, &seed)
}

fn rewrite_run_id(value: &mut Value, old: &str, new: &str) {
    match value {
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                if key == "run_id" && item.as_str() == Some(old) {
                    *item = Value::String(new.to_owned());
                } else if key == "event_id" {
                    if let Some(text) = item.as_str() {
                        if text.starts_with(&format!("evt-{old}-")) {
                            *item = Value::String(text.replacen(old, new, 1));
                        }
                    }
                } else {
                    rewrite_run_id(item, old, new);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_run_id(item, old, new);
            }
        }
        _ => {}
    }
}

/// Validate and import a redacted export archive into a new local bundle. Never overwrites.
pub fn import_evidence_archive(
    target_root: &Path,
    archive_path: &Path,
    redactor: &Redactor,
    now_unix: u64,
) -> Result<Value, StageError> {
    let entries = read_tar_gz(archive_path)?;
    let mut by_name: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (name, bytes) in entries {
        if by_name.insert(name.clone(), bytes).is_some() {
            return Err(integrity_error(format!(
                "archive contains duplicate entry '{name}'"
            )));
        }
    }
    let manifest_bytes = by_name
        .remove("EXPORT-MANIFEST.json")
        .ok_or_else(|| schema_error("import archive is missing EXPORT-MANIFEST.json"))?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| schema_error(format!("import manifest json: {error}")))?;
    if manifest.get("schema_version").and_then(Value::as_u64) != Some(EXPORT_SCHEMA_VERSION as u64)
        || manifest.get("kind").and_then(Value::as_str) != Some("stage.evidence.export_manifest")
        || manifest.get("algorithm").and_then(Value::as_str) != Some("sha256")
    {
        return Err(schema_error(
            "import manifest has unsupported schema_version, kind or algorithm",
        ));
    }
    let manifest_files = manifest
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| schema_error("import manifest files must be an array"))?;
    let mut listed = BTreeSet::new();
    for item in manifest_files {
        let path = item
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| schema_error("import manifest entry missing path"))?;
        if !safe_relative(path) || path == "EXPORT-MANIFEST.json" {
            return Err(integrity_error(format!(
                "import manifest lists invalid path '{path}'"
            )));
        }
        if !listed.insert(path.to_owned()) {
            return Err(integrity_error(format!(
                "import manifest lists duplicate path '{path}'"
            )));
        }
        let bytes = by_name
            .get(path)
            .ok_or_else(|| integrity_error(format!("import archive missing '{path}'")))?;
        let expected_bytes = item
            .get("bytes")
            .and_then(Value::as_u64)
            .ok_or_else(|| schema_error(format!("import manifest entry '{path}' missing bytes")))?;
        let expected_sha = item.get("sha256").and_then(Value::as_str).ok_or_else(|| {
            schema_error(format!("import manifest entry '{path}' missing sha256"))
        })?;
        if bytes.len() as u64 != expected_bytes {
            return Err(integrity_error(format!(
                "import entry '{path}' size does not match manifest"
            )));
        }
        if evidence_v2::sha256_hex(bytes) != expected_sha {
            return Err(integrity_error(format!(
                "import entry '{path}' hash does not match manifest"
            )));
        }
    }
    for name in by_name.keys() {
        if !listed.contains(name) {
            return Err(integrity_error(format!(
                "import archive contains unmanifested entry '{name}'"
            )));
        }
    }
    let export_bytes = by_name
        .get("export.json")
        .ok_or_else(|| schema_error("import archive is missing export.json"))?;
    let export_value: Value = serde_json::from_slice(export_bytes)
        .map_err(|error| schema_error(format!("import export.json: {error}")))?;
    if export_value.get("schema_version").and_then(Value::as_u64)
        != Some(EXPORT_SCHEMA_VERSION as u64)
        || export_value.get("kind").and_then(Value::as_str) != Some("stage.evidence.export")
    {
        return Err(schema_error(
            "import export.json has unsupported schema_version or kind",
        ));
    }
    let export_id = export_value
        .get("export_id")
        .and_then(Value::as_str)
        .ok_or_else(|| schema_error("import export.json missing export_id"))?
        .to_owned();
    if let Some(manifest_export_id) = manifest.get("export_id").and_then(Value::as_str) {
        if manifest_export_id != export_id {
            return Err(integrity_error(
                "import manifest export_id disagrees with export.json",
            ));
        }
    }
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();

    // Collect bundle files and re-run redaction on every text/json file.
    let mut bundle_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (name, bytes) in &by_name {
        let Some(relative) = name.strip_prefix("bundle/") else {
            continue;
        };
        if !safe_relative(relative) || relative == "integrity.json" || relative == "import.json" {
            if relative == "integrity.json" || relative == "import.json" {
                continue;
            }
            return Err(integrity_error(format!(
                "import bundle path is invalid: '{relative}'"
            )));
        }
        let is_json = relative.ends_with(".json");
        let is_text = is_json || is_text_path(relative);
        let scrubbed = if is_json {
            let (bytes, local) = redact_json_file(redactor, bytes);
            merge_counts(&mut counts, local);
            bytes
        } else if is_text {
            let (bytes, local) = redact_text_file(redactor, bytes);
            merge_counts(&mut counts, local);
            bytes
        } else {
            bytes.clone()
        };
        bundle_files.insert(relative.to_owned(), scrubbed);
    }
    for required in [
        "run.json",
        "verdict.json",
        "provenance.json",
        "fingerprint.json",
        "cleanup.json",
        "capture.json",
        "artifacts/manifest.json",
        "events.ndjson",
    ] {
        if !bundle_files.contains_key(required) {
            return Err(schema_error(format!(
                "import bundle is missing required file '{required}'"
            )));
        }
    }
    let run_value: Value = serde_json::from_slice(
        bundle_files
            .get("run.json")
            .ok_or_else(|| schema_error("import bundle missing run.json"))?,
    )
    .map_err(|error| schema_error(format!("import run.json: {error}")))?;
    if run_value.get("schema_version").and_then(Value::as_u64)
        != Some(EVIDENCE_SCHEMA_VERSION as u64)
        || run_value.get("kind").and_then(Value::as_str) != Some("run")
    {
        return Err(schema_error(
            "import bundle run.json has unsupported schema_version or kind",
        ));
    }
    let run: RunRecord = serde_json::from_value(run_value)
        .map_err(|error| schema_error(format!("import run.json shape: {error}")))?;
    let original_run_id = run.run_id.clone();
    let archive_hash = evidence_v2::sha256_hex(&fs::read(archive_path).map_err(|error| {
        archive_error(
            ErrorCode::HostIoError,
            format!("re-read archive for import id: {error}"),
        )
    })?);
    let mut attempt = 0u32;
    let mut new_run_id = parse_import_run_id(now_unix, &archive_hash, attempt);
    while target_root
        .join("runs")
        .join(run.mode.as_str())
        .join(&new_run_id)
        .exists()
        || target_root.join("staging").join(&new_run_id).exists()
    {
        attempt = attempt.saturating_add(1);
        new_run_id = parse_import_run_id(now_unix, &archive_hash, attempt);
    }
    let staging_dir = target_root.join("staging").join(&new_run_id);
    if staging_dir.exists() {
        return Err(integrity_error(
            "import staging directory already exists; retry",
        ));
    }

    // Rewrite run_id consistently in every JSON/NDJSON file.
    for (relative, bytes) in bundle_files {
        let rewritten = if relative == "events.ndjson" {
            let mut out = String::new();
            for line in String::from_utf8_lossy(&bytes).lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let mut value: Value = serde_json::from_str(trimmed)
                    .map_err(|error| schema_error(format!("import event line: {error}")))?;
                rewrite_run_id(&mut value, &original_run_id, &new_run_id);
                let (scrubbed, local) = redactor.scrub_with_report(&value, now_unix);
                merge_counts(&mut counts, local.counts_by_rule);
                out.push_str(
                    &serde_json::to_string(&scrubbed).map_err(|error| {
                        schema_error(format!("serialize import event: {error}"))
                    })?,
                );
                out.push('\n');
            }
            out.into_bytes()
        } else if relative.ends_with(".json") {
            let mut value: Value = serde_json::from_slice(&bytes)
                .map_err(|error| schema_error(format!("import {relative} json: {error}")))?;
            rewrite_run_id(&mut value, &original_run_id, &new_run_id);
            let (scrubbed, local) = redactor.scrub_with_report(&value, now_unix);
            merge_counts(&mut counts, local.counts_by_rule);
            let mut text = serde_json::to_string_pretty(&scrubbed)
                .map_err(|error| schema_error(format!("serialize import {relative}: {error}")))?;
            text.push('\n');
            text.into_bytes()
        } else {
            bytes
        };
        store::write_atomic_private(&staging_dir.join(&relative), &rewritten, 0o600)?;
    }
    // Normalize run.files to include measurements when present.
    let mut run_value: Value = serde_json::from_slice(
        &fs::read(staging_dir.join("run.json"))
            .map_err(|error| integrity_error(format!("read staged run.json: {error}")))?,
    )
    .map_err(|error| schema_error(format!("staged run.json: {error}")))?;
    if let Some(object) = run_value.as_object_mut() {
        if !staging_dir.join("measurements.json").exists() {
            if let Some(files) = object.get_mut("files").and_then(Value::as_object_mut) {
                files.remove("measurements");
            }
        }
    }
    let mut run_text = serde_json::to_string_pretty(&run_value)
        .map_err(|error| schema_error(format!("serialize staged run.json: {error}")))?;
    run_text.push('\n');
    store::write_atomic_private(&staging_dir.join("run.json"), run_text.as_bytes(), 0o600)?;
    let import_record = ImportRecord {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        kind: String::from("import"),
        run_id: new_run_id.clone(),
        export_id: export_id.clone(),
        original_run_id: original_run_id.clone(),
        trust: String::from("imported"),
        imported_at: format_timestamp(now_unix),
        rules_version: REDACTION_RULES_VERSION,
    };
    let mut import_text = serde_json::to_string_pretty(&import_record)
        .map_err(|error| schema_error(format!("serialize import.json: {error}")))?;
    import_text.push('\n');
    store::write_atomic_private(
        &staging_dir.join("import.json"),
        import_text.as_bytes(),
        0o600,
    )?;

    let published = publish_staging_bundle(target_root, &staging_dir, &new_run_id, run.mode)?;
    let verified = verify_bundle(&published)?;
    Ok(json!({
        "schema_version": EXPORT_SCHEMA_VERSION,
        "run_id": verified.run_id,
        "original_run_id": original_run_id,
        "export_id": export_id,
        "mode": verified.mode.as_str(),
        "result": verified.result.as_str(),
        "trust": "imported",
        "imported_at": format_timestamp(now_unix),
        "verified": true,
        "rules_version": REDACTION_RULES_VERSION,
        "redaction": {
            "rules_version": REDACTION_RULES_VERSION,
            "counts_by_rule": counts,
        },
        "bundle_dir": format!("runs/{}/{}", verified.mode.as_str(), verified.run_id),
    }))
}

/// Deterministic archive helper for doctor diagnostic bundles.
pub fn write_diagnostic_archive(
    out_path: &Path,
    mut entries: Vec<(String, Vec<u8>)>,
) -> Result<u64, StageError> {
    let manifest_entries: Vec<Value> = entries
        .iter()
        .map(|(path, bytes)| {
            json!({
                "path": path,
                "bytes": bytes.len(),
                "sha256": evidence_v2::sha256_hex(bytes),
            })
        })
        .collect();
    let manifest = json!({
        "schema_version": EXPORT_SCHEMA_VERSION,
        "kind": "stage.doctor.manifest",
        "algorithm": "sha256",
        "files": manifest_entries,
    });
    entries.push((
        String::from("manifest.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&manifest).unwrap_or_else(|_| "{}".into())
        )
        .into_bytes(),
    ));
    let bytes = deterministic_tar_gz(&entries)?;
    store::write_atomic_user(out_path, &bytes)?;
    Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}

fn publish_staging_bundle(
    evidence_root: &Path,
    staging_dir: &Path,
    run_id: &str,
    mode: stage_core::mode::ModeId,
) -> Result<PathBuf, StageError> {
    if run_id.is_empty()
        || run_id.contains('/')
        || run_id.contains('\\')
        || run_id == "."
        || run_id == ".."
    {
        return Err(integrity_error("invalid run_id for staging bundle"));
    }
    let mode_marker = staging_dir.join(".mode");
    if mode_marker.exists() {
        store::remove_file_if_exists(&mode_marker)?;
    }
    let mut entries = Vec::new();
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    collect_bundle_files(staging_dir, "", &mut files)?;
    for relative in files.keys() {
        if relative == "integrity.json" {
            continue;
        }
        let bytes = fs::read(staging_dir.join(relative))
            .map_err(|error| integrity_error(format!("read staged file: {error}")))?;
        entries.push(json!({
            "path": relative,
            "bytes": bytes.len(),
            "sha256": evidence_v2::sha256_hex(&bytes),
        }));
    }
    entries.sort_by(|a, b| {
        a.get("path")
            .and_then(Value::as_str)
            .cmp(&b.get("path").and_then(Value::as_str))
    });
    let integrity = json!({
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "kind": "integrity",
        "algorithm": "sha256",
        "signature": null,
        "files": entries,
    });
    let mut text = serde_json::to_string_pretty(&integrity)
        .map_err(|error| schema_error(format!("serialize integrity.json: {error}")))?;
    text.push('\n');
    store::write_atomic_private(&staging_dir.join("integrity.json"), text.as_bytes(), 0o600)?;
    for file in files.keys() {
        store::sync_file(&staging_dir.join(file))?;
    }
    let parent = evidence_root.join("runs").join(mode.as_str());
    store::ensure_private_dir(&parent)?;
    let destination = parent.join(run_id);
    if destination.exists() {
        return Err(integrity_error(format!(
            "sealed evidence bundle already exists for {run_id}"
        )));
    }
    store::rename_file(staging_dir, &destination)?;
    store::set_tree_read_only(&destination)?;
    Ok(destination)
}
