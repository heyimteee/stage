#![allow(clippy::result_large_err)]
//! Deterministic redacted evidence export/import and doctor diagnostic archives.
//!
//! Archives are uncompressed deterministic POSIX ustar files wrapped in a gzip stream
//! with mtime 0. All writes go through `evidence_v2` durable primitives.

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufReader, Cursor, Read, Write};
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

fn archive_io_error(context: &str, error: std::io::Error) -> StageError {
    archive_error(ErrorCode::HostIoError, format!("{context}: {error}"))
}

fn write_tar_entry<W: Write>(
    writer: &mut W,
    path: &str,
    size: u64,
    reader: &mut dyn Read,
) -> Result<(), StageError> {
    let header = tar_header(path, size)?;
    writer
        .write_all(&header)
        .map_err(|error| archive_io_error("write archive header", error))?;
    let mut buffer = [0u8; 64 * 1024];
    let mut remaining = size;
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = reader
            .read(&mut buffer[..want])
            .map_err(|error| archive_io_error("read archive source", error))?;
        if read == 0 {
            return Err(integrity_error(format!(
                "archive source '{path}' is truncated"
            )));
        }
        writer
            .write_all(&buffer[..read])
            .map_err(|error| archive_io_error("write archive entry", error))?;
        remaining = remaining.saturating_sub(read as u64);
    }
    let pad = ((512 - (size % 512)) % 512) as usize;
    if pad > 0 {
        writer
            .write_all(&[0u8; 512][..pad])
            .map_err(|error| archive_io_error("write archive padding", error))?;
    }
    Ok(())
}

trait TarSource {
    fn entry_path(&self) -> &str;
    fn write_entry<W: Write>(&self, writer: &mut W) -> Result<(), StageError>;
}

impl TarSource for (String, Vec<u8>) {
    fn entry_path(&self) -> &str {
        &self.0
    }

    fn write_entry<W: Write>(&self, writer: &mut W) -> Result<(), StageError> {
        let size = u64::try_from(self.1.len()).unwrap_or(u64::MAX);
        let mut reader = Cursor::new(self.1.as_slice());
        write_tar_entry(writer, &self.0, size, &mut reader)
    }
}

#[derive(Debug)]
pub(crate) enum ArchiveData {
    Bytes(Vec<u8>),
    File {
        path: std::path::PathBuf,
        bytes: u64,
    },
}

#[derive(Debug)]
pub(crate) struct ArchiveEntry {
    pub(crate) path: String,
    pub(crate) data: ArchiveData,
}

enum PreparedEntry {
    Bytes(Vec<u8>),
    File {
        path: std::path::PathBuf,
        bytes: u64,
        sha256: String,
    },
}

impl PreparedEntry {
    fn byte_len(&self) -> u64 {
        match self {
            PreparedEntry::Bytes(bytes) => u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            PreparedEntry::File { bytes, .. } => *bytes,
        }
    }

    fn sha256(&self) -> String {
        match self {
            PreparedEntry::Bytes(bytes) => evidence_v2::sha256_hex(bytes),
            PreparedEntry::File { sha256, .. } => sha256.clone(),
        }
    }

    fn into_archive_data(self) -> ArchiveData {
        match self {
            PreparedEntry::Bytes(bytes) => ArchiveData::Bytes(bytes),
            PreparedEntry::File { path, bytes, .. } => ArchiveData::File { path, bytes },
        }
    }
}

impl TarSource for ArchiveEntry {
    fn entry_path(&self) -> &str {
        &self.path
    }

    fn write_entry<W: Write>(&self, writer: &mut W) -> Result<(), StageError> {
        match &self.data {
            ArchiveData::Bytes(bytes) => {
                let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                let mut reader = Cursor::new(bytes.as_slice());
                write_tar_entry(writer, &self.path, size, &mut reader)
            }
            ArchiveData::File { path, bytes } => {
                let file = fs::File::open(path).map_err(|error| {
                    integrity_error(format!("read archive source {}: {error}", path.display()))
                })?;
                let mut reader = BufReader::new(file);
                write_tar_entry(writer, &self.path, *bytes, &mut reader)
            }
        }
    }
}

fn write_tar_gz_items<W: Write, T: TarSource>(
    writer: W,
    mut items: Vec<&T>,
) -> Result<(), StageError> {
    items.sort_by(|a, b| a.entry_path().cmp(b.entry_path()));
    let mut seen = BTreeSet::new();
    for item in &items {
        if !seen.insert(item.entry_path()) {
            return Err(config_error(format!(
                "duplicate archive path '{}'",
                item.entry_path()
            )));
        }
    }
    let mut encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(writer, flate2::Compression::default());
    for item in items {
        item.write_entry(&mut encoder)?;
    }
    encoder
        .write_all(&[0u8; 1024])
        .map_err(|error| archive_io_error("write archive trailer", error))?;
    encoder
        .finish()
        .map_err(|error| archive_io_error("finish gzip archive", error))?;
    Ok(())
}

/// Produce a deterministic tar byte stream for sorted `(path, bytes)` entries.
pub fn deterministic_tar(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, StageError> {
    let mut sorted: Vec<&(String, Vec<u8>)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in sorted {
        if !seen.insert(item.0.as_str()) {
            return Err(config_error(format!("duplicate archive path '{}'", item.0)));
        }
        let header = tar_header(&item.0, u64::try_from(item.1.len()).unwrap_or(u64::MAX))?;
        out.extend_from_slice(&header);
        out.extend_from_slice(&item.1);
        let pad = (512 - (item.1.len() % 512)) % 512;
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
        .map_err(|error| archive_io_error("gzip write", error))?;
    encoder
        .finish()
        .map_err(|error| archive_io_error("gzip finish", error))
}

pub fn deterministic_tar_gz(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, StageError> {
    let items: Vec<&(String, Vec<u8>)> = entries.iter().collect();
    let mut out = Vec::new();
    write_tar_gz_items(&mut out, items)?;
    Ok(out)
}

fn stream_file_sha256(path: &Path) -> Result<(u64, String), StageError> {
    use sha2::{Digest, Sha256};
    let file = fs::File::open(path)
        .map_err(|error| integrity_error(format!("read {}: {error}", path.display())))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| integrity_error(format!("read {}: {error}", path.display())))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        hasher.update(&buffer[..read]);
    }
    let digest = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok((total, digest))
}

fn read_up_to<R: Read>(
    reader: &mut R,
    buffer: &mut [u8],
    consumed: &mut u64,
    limit: u64,
) -> Result<usize, StageError> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        let read = reader
            .read(&mut buffer[filled..])
            .map_err(|error| integrity_error(format!("archive read failed: {error}")))?;
        if read == 0 {
            break;
        }
        filled += read;
        *consumed = consumed.saturating_add(read as u64);
        if *consumed > limit {
            return Err(integrity_error("archive exceeds decompressed size limit"));
        }
    }
    Ok(filled)
}

fn read_exact_or_error<R: Read>(
    reader: &mut R,
    buffer: &mut [u8],
    consumed: &mut u64,
    limit: u64,
    context: &str,
) -> Result<(), StageError> {
    let read = read_up_to(reader, buffer, consumed, limit)?;
    if read != buffer.len() {
        return Err(integrity_error(format!("archive {context} is truncated")));
    }
    Ok(())
}

fn parse_tar_reader<R: Read>(
    reader: &mut R,
    consumed: &mut u64,
) -> Result<Vec<(String, Vec<u8>)>, StageError> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    let mut total: u64 = 0;
    let limit = EXPORT_MAX_DECOMPRESSED_BYTES;
    loop {
        let mut header = [0u8; 512];
        let filled = read_up_to(reader, &mut header, consumed, limit)?;
        if filled == 0 {
            break;
        }
        if filled < 512 {
            return Err(integrity_error("archive header is truncated"));
        }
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
        let size_usize = usize::try_from(size)
            .map_err(|_| integrity_error("archive entry size does not fit memory"))?;
        let mut bytes = vec![0u8; size_usize];
        if size_usize > 0 {
            read_exact_or_error(
                reader,
                &mut bytes,
                consumed,
                limit,
                &format!("entry '{path}'"),
            )?;
        }
        let pad = ((512 - (size_usize % 512)) % 512) as usize;
        if pad > 0 {
            let mut padding = [0u8; 512];
            read_exact_or_error(reader, &mut padding[..pad], consumed, limit, "padding")?;
        }
        entries.push((path, bytes));
    }
    Ok(entries)
}

/// Parse an uncompressed tar stream safely, bounded by file count and total size.
pub fn parse_tar(tar: &[u8]) -> Result<Vec<(String, Vec<u8>)>, StageError> {
    let mut reader = Cursor::new(tar);
    let mut consumed = 0u64;
    parse_tar_reader(&mut reader, &mut consumed)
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
    let mut decoder = flate2::read::GzDecoder::new(BufReader::new(file));
    let mut consumed = 0u64;
    let entries = parse_tar_reader(&mut decoder, &mut consumed)?;
    // Drain the remaining tar padding and gzip trailer so CRC errors are detected.
    let mut buffer = [0u8; 8192];
    loop {
        let read = decoder
            .read(&mut buffer)
            .map_err(|error| integrity_error(format!("archive gzip is invalid: {error}")))?;
        if read == 0 {
            break;
        }
        consumed = consumed.saturating_add(read as u64);
        if consumed > EXPORT_MAX_DECOMPRESSED_BYTES {
            return Err(integrity_error(
                "archive decompressed data exceeds size limit",
            ));
        }
    }
    Ok(entries)
}

fn collect_bundle_paths(bundle_dir: &Path) -> Result<Vec<String>, StageError> {
    let mut out = Vec::new();
    collect_bundle_paths_inner(bundle_dir, "", &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_bundle_paths_inner(
    bundle_dir: &Path,
    relative: &str,
    out: &mut Vec<String>,
) -> Result<(), StageError> {
    let dir = if relative.is_empty() {
        bundle_dir.to_path_buf()
    } else {
        bundle_dir.join(relative)
    };
    let entries = fs::read_dir(&dir).map_err(|error| {
        integrity_error(format!("read bundle directory {}: {error}", dir.display()))
    })?;
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            integrity_error(format!(
                "read bundle directory entry {}: {error}",
                dir.display()
            ))
        })?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    for name in names {
        let child_rel = if relative.is_empty() {
            name
        } else {
            format!("{relative}/{name}")
        };
        let path = bundle_dir.join(&child_rel);
        let meta = fs::symlink_metadata(&path).map_err(|error| {
            integrity_error(format!("stat bundle file '{}': {error}", child_rel))
        })?;
        if meta.file_type().is_symlink() {
            return Err(integrity_error(format!(
                "bundle contains symlink '{child_rel}'"
            )));
        }
        if meta.is_dir() {
            collect_bundle_paths_inner(bundle_dir, &child_rel, out)?;
        } else if meta.is_file() {
            out.push(child_rel);
        } else {
            return Err(integrity_error(format!(
                "bundle contains non-regular file '{child_rel}'"
            )));
        }
    }
    Ok(())
}

fn collect_bundle_files(
    bundle_dir: &Path,
    relative: &str,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), StageError> {
    let dir = if relative.is_empty() {
        bundle_dir.to_path_buf()
    } else {
        bundle_dir.join(relative)
    };
    let entries = fs::read_dir(&dir).map_err(|error| {
        integrity_error(format!("read bundle directory {}: {error}", dir.display()))
    })?;
    let mut names: Vec<String> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            integrity_error(format!(
                "read bundle directory entry {}: {error}",
                dir.display()
            ))
        })?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    for name in names {
        let child_rel = if relative.is_empty() {
            name
        } else {
            format!("{relative}/{name}")
        };
        let path = bundle_dir.join(&child_rel);
        let meta = fs::symlink_metadata(&path).map_err(|error| {
            integrity_error(format!("stat bundle file '{}': {error}", child_rel))
        })?;
        if meta.file_type().is_symlink() {
            return Err(integrity_error(format!(
                "bundle contains symlink '{child_rel}'"
            )));
        }
        if meta.is_dir() {
            collect_bundle_files(bundle_dir, &child_rel, out)?;
        } else if meta.is_file() {
            let bytes = fs::read(&path).map_err(|error| {
                integrity_error(format!("read bundle file '{}': {error}", child_rel))
            })?;
            out.insert(child_rel, bytes);
        } else {
            return Err(integrity_error(format!(
                "bundle contains non-regular file '{child_rel}'"
            )));
        }
    }
    Ok(())
}

fn sanitize_path_segment(redactor: &Redactor, segment: &str) -> String {
    let scrubbed = redactor.scrub_str(segment);
    let cleaned: String = scrubbed
        .chars()
        .map(|ch| {
            if ch == '/' || ch == '\\' || ch == '\0' {
                '_'
            } else {
                ch
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        String::from("_")
    } else {
        cleaned
    }
}

fn sanitize_relative_path(redactor: &Redactor, relative: &str) -> Result<String, StageError> {
    let parts: Vec<String> = relative
        .split('/')
        .map(|segment| sanitize_path_segment(redactor, segment))
        .collect();
    let joined = parts.join("/");
    if !safe_relative(&joined) {
        return Err(integrity_error(format!(
            "redacted archive path is invalid: '{joined}'"
        )));
    }
    Ok(joined)
}

fn build_path_map(
    paths: &[String],
    redactor: &Redactor,
) -> Result<BTreeMap<String, String>, StageError> {
    let mut used = BTreeSet::new();
    let mut map = BTreeMap::new();
    for old in paths {
        let mut candidate = sanitize_relative_path(redactor, old)?;
        if used.contains(&candidate) {
            let suffix = &evidence_v2::sha256_hex(old.as_bytes())[..8];
            let (dir, file) = match candidate.rsplit_once('/') {
                Some((dir, file)) => (format!("{dir}/"), file.to_owned()),
                None => (String::new(), candidate.clone()),
            };
            let base = if let Some((stem, ext)) = file.rsplit_once('.') {
                format!("{stem}-{suffix}.{ext}")
            } else {
                format!("{file}-{suffix}")
            };
            candidate = format!("{dir}{base}");
            let mut attempt = 1u32;
            while used.contains(&candidate) {
                candidate = format!("{dir}{base}-{attempt}");
                attempt = attempt.saturating_add(1);
            }
        }
        used.insert(candidate.clone());
        map.insert(old.clone(), candidate);
    }
    Ok(map)
}

fn rewrite_path_refs(value: &mut Value, map: &BTreeMap<String, String>) {
    match value {
        Value::String(text) => {
            if let Some(new) = map.get(text.as_str()) {
                *text = new.clone();
            } else if let Some(rest) = text.strip_prefix("./") {
                if let Some(new) = map.get(rest) {
                    *text = new.clone();
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                rewrite_path_refs(item, map);
            }
        }
        Value::Object(object) => {
            for item in object.values_mut() {
                rewrite_path_refs(item, map);
            }
        }
        _ => {}
    }
}

fn rewrite_paths_in_text(text: &str, map: &BTreeMap<String, String>) -> String {
    let mut entries: Vec<(&String, &String)> = map.iter().collect();
    entries.sort_by_key(|(old, _)| std::cmp::Reverse(old.len()));
    let mut out = text.to_owned();
    for (old, new) in entries {
        if old.contains('/') && old != new {
            out = out.replace(old, new);
        }
    }
    out
}

fn redact_json_bytes_with_paths(
    redactor: &Redactor,
    bytes: &[u8],
    map: &BTreeMap<String, String>,
    now_unix: u64,
) -> Result<(Vec<u8>, BTreeMap<String, u64>), StageError> {
    let mut value: Value = serde_json::from_slice(bytes)
        .map_err(|error| schema_error(format!("export json file is invalid: {error}")))?;
    rewrite_path_refs(&mut value, map);
    let (scrubbed, report) = redactor.scrub_with_report(&value, now_unix);
    let mut text = serde_json::to_string_pretty(&scrubbed)
        .map_err(|error| schema_error(format!("serialize redacted export json: {error}")))?;
    text.push('\n');
    Ok((text.into_bytes(), report.counts_by_rule))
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

fn redact_json_value_bytes(
    redactor: &Redactor,
    value: &Value,
    now_unix: u64,
) -> Result<(Vec<u8>, BTreeMap<String, u64>), StageError> {
    let (scrubbed, report) = redactor.scrub_with_report(value, now_unix);
    let mut text = serde_json::to_string_pretty(&scrubbed)
        .map_err(|error| schema_error(format!("serialize redacted export json: {error}")))?;
    text.push('\n');
    Ok((text.into_bytes(), report.counts_by_rule))
}

/// Build the deterministic redacted schema-v2 export archive entries for a sealed v2 bundle.
fn build_export_archive_entries(
    evidence_root: &Path,
    run_id: &str,
    options: &ExportOptions,
    redactor: &Redactor,
    now_unix: u64,
) -> Result<(Vec<ArchiveEntry>, Value), StageError> {
    let verified = find_v2_bundle(evidence_root, run_id)?;
    let bundle_dir = verified.path.clone();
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

    let paths = collect_bundle_paths(&bundle_dir)?;
    let path_map = build_path_map(&paths, redactor)?;
    let artifacts_manifest: ArtifactManifest = if path_map.contains_key("artifacts/manifest.json") {
        let bytes = fs::read(bundle_dir.join("artifacts/manifest.json"))
            .map_err(|error| integrity_error(format!("read artifacts/manifest.json: {error}")))?;
        let manifest: ArtifactManifest = serde_json::from_slice(&bytes)
            .map_err(|error| schema_error(format!("artifacts/manifest.json: {error}")))?;
        if manifest.schema_version != EVIDENCE_SCHEMA_VERSION
            || manifest.kind != stage_core::evidence_v2::EVIDENCE_KIND_ARTIFACTS
            || manifest.run_id != original_run_id
        {
            return Err(schema_error(
                "artifacts/manifest.json has invalid schema, kind or run_id",
            ));
        }
        manifest
    } else {
        return Err(integrity_error(
            "evidence bundle is missing artifacts/manifest.json",
        ));
    };
    let include_artifact = |artifact: &evidence_v2::ArtifactRecord| -> bool {
        match artifact.privacy_class {
            ArtifactPrivacy::SensitiveVisual => options.include_visual,
            ArtifactPrivacy::Public => options.include_artifacts,
            // Local-restricted artifacts may contain unrelated local data and are never shared.
            ArtifactPrivacy::LocalRestricted => false,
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
    let mut bundle_entries: BTreeMap<String, PreparedEntry> = BTreeMap::new();
    let mut events_tail: Vec<Value> = Vec::new();
    if path_map.contains_key("events.ndjson") {
        let events_bytes = fs::read(bundle_dir.join("events.ndjson"))
            .map_err(|error| integrity_error(format!("read events.ndjson: {error}")))?;
        let mut all_events: Vec<Value> = Vec::new();
        for line in String::from_utf8_lossy(&events_bytes).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(trimmed)
                .map_err(|error| schema_error(format!("events.ndjson: {error}")))?;
            all_events.push(value);
        }
        let keep_events = options.include_events.min(all_events.len());
        if keep_events > 0 {
            events_tail = all_events[all_events.len() - keep_events..].to_vec();
        }
    }

    for relative in &paths {
        let new_relative = path_map
            .get(relative)
            .cloned()
            .ok_or_else(|| integrity_error(format!("missing path mapping for '{relative}'")))?;
        if relative == "integrity.json" || relative == "import.json" || relative == "events.ndjson"
        {
            continue;
        }
        if relative == "artifacts/manifest.json" {
            continue;
        }
        if relative.starts_with("artifacts/") {
            if !kept_artifact_paths.contains(relative) {
                continue;
            }
            let source = bundle_dir.join(relative);
            let prepared = if is_text_path(relative) {
                let bytes = fs::read(&source).map_err(|error| {
                    integrity_error(format!("read artifact '{relative}': {error}"))
                })?;
                let text = String::from_utf8_lossy(&bytes);
                let rewritten = rewrite_paths_in_text(&text, &path_map);
                let (scrubbed, local) = redactor.scrub_str_counted(&rewritten);
                merge_counts(&mut counts, local);
                PreparedEntry::Bytes(scrubbed.into_bytes())
            } else {
                let (bytes, sha256) = stream_file_sha256(&source)?;
                PreparedEntry::File {
                    path: source,
                    bytes,
                    sha256,
                }
            };
            bundle_entries.insert(new_relative, prepared);
            continue;
        }
        if relative.starts_with("screenshots/") || relative.starts_with("video/") {
            if !options.include_visual || !kept_artifact_paths.contains(relative) {
                continue;
            }
            let source = bundle_dir.join(relative);
            let prepared = if is_text_path(relative) {
                let bytes = fs::read(&source).map_err(|error| {
                    integrity_error(format!("read visual artifact '{relative}': {error}"))
                })?;
                let text = String::from_utf8_lossy(&bytes);
                let rewritten = rewrite_paths_in_text(&text, &path_map);
                let (scrubbed, local) = redactor.scrub_str_counted(&rewritten);
                merge_counts(&mut counts, local);
                PreparedEntry::Bytes(scrubbed.into_bytes())
            } else {
                let (bytes, sha256) = stream_file_sha256(&source)?;
                PreparedEntry::File {
                    path: source,
                    bytes,
                    sha256,
                }
            };
            bundle_entries.insert(new_relative, prepared);
            continue;
        }
        if relative.starts_with("logs/") && !options.include_logs {
            continue;
        }
        let is_json = relative.ends_with(".json");
        let is_text = is_json || is_text_path(relative);
        if is_text {
            let bytes = fs::read(bundle_dir.join(relative)).map_err(|error| {
                integrity_error(format!("read bundle file '{relative}': {error}"))
            })?;
            if is_json {
                let (scrubbed, local) =
                    redact_json_bytes_with_paths(redactor, &bytes, &path_map, source_timestamp)?;
                merge_counts(&mut counts, local);
                bundle_entries.insert(new_relative, PreparedEntry::Bytes(scrubbed));
            } else {
                let text = String::from_utf8_lossy(&bytes);
                let rewritten = rewrite_paths_in_text(&text, &path_map);
                let (scrubbed, local) = redactor.scrub_str_counted(&rewritten);
                merge_counts(&mut counts, local);
                bundle_entries.insert(new_relative, PreparedEntry::Bytes(scrubbed.into_bytes()));
            }
        } else if relative.starts_with("diagnostics/") {
            let bytes = fs::read(bundle_dir.join(relative)).map_err(|error| {
                integrity_error(format!("read diagnostic '{relative}': {error}"))
            })?;
            let text = String::from_utf8_lossy(&bytes);
            let rewritten = rewrite_paths_in_text(&text, &path_map);
            let (scrubbed, local) = redactor.scrub_str_counted(&rewritten);
            merge_counts(&mut counts, local);
            bundle_entries.insert(new_relative, PreparedEntry::Bytes(scrubbed.into_bytes()));
        }
    }

    let manifest_rel = path_map
        .get("artifacts/manifest.json")
        .cloned()
        .ok_or_else(|| integrity_error("missing path mapping for artifacts/manifest.json"))?;
    let mut updated_artifacts = Vec::new();
    for artifact in artifacts_manifest
        .artifacts
        .iter()
        .filter(|artifact| kept_artifact_ids.contains(&artifact.artifact_id))
    {
        let new_path = path_map.get(&artifact.path).cloned().ok_or_else(|| {
            integrity_error(format!(
                "missing path mapping for artifact '{}'",
                artifact.path
            ))
        })?;
        let prepared = bundle_entries.get(&new_path).ok_or_else(|| {
            integrity_error(format!(
                "kept artifact '{}' was not exported",
                artifact.path
            ))
        })?;
        let mut updated = artifact.clone();
        updated.path = new_path;
        updated.bytes = prepared.byte_len();
        updated.sha256 = prepared.sha256();
        updated_artifacts.push(updated);
    }
    let final_manifest = ArtifactManifest::new(&original_run_id, updated_artifacts);
    let manifest_value = serde_json::to_value(&final_manifest)
        .map_err(|error| schema_error(format!("serialize filtered artifacts: {error}")))?;
    let (manifest_bytes, local) =
        redact_json_value_bytes(redactor, &manifest_value, source_timestamp)?;
    merge_counts(&mut counts, local);
    bundle_entries.insert(manifest_rel, PreparedEntry::Bytes(manifest_bytes));

    let mut events_text = String::new();
    for mut value in events_tail {
        rewrite_path_refs(&mut value, &path_map);
        let (scrubbed, local) = redactor.scrub_with_report(&value, source_timestamp);
        merge_counts(&mut counts, local.counts_by_rule);
        let line = serde_json::to_string(&scrubbed)
            .map_err(|error| schema_error(format!("serialize exported event: {error}")))?;
        events_text.push_str(&line);
        events_text.push('\n');
    }
    bundle_entries.insert(
        String::from("events.ndjson"),
        PreparedEntry::Bytes(events_text.into_bytes()),
    );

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
            "events_included": bundle_entries.get("events.ndjson").map(|entry| match entry {
                PreparedEntry::Bytes(bytes) => String::from_utf8_lossy(bytes).lines().count(),
                PreparedEntry::File { .. } => 0,
            }).unwrap_or(0),
            "artifacts_included": kept_artifact_ids.len(),
        },
        "redaction": redaction_report,
        "trust": "exported",
        "rules_version": REDACTION_RULES_VERSION,
    });

    let export_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&export_json)
            .map_err(|error| schema_error(format!("serialize export.json: {error}")))?
    )
    .into_bytes();
    let redaction_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "schema_version": EXPORT_SCHEMA_VERSION,
            "kind": "redaction",
            "rules_version": REDACTION_RULES_VERSION,
            "applied_at": source_timestamp,
            "counts_by_rule": counts,
        }))
        .map_err(|error| schema_error(format!("serialize redaction.json: {error}")))?
    )
    .into_bytes();
    let mut manifest_entries = vec![
        json!({
            "path": "export.json",
            "bytes": export_text.len(),
            "sha256": evidence_v2::sha256_hex(&export_text),
        }),
        json!({
            "path": "redaction.json",
            "bytes": redaction_text.len(),
            "sha256": evidence_v2::sha256_hex(&redaction_text),
        }),
    ];
    let mut archive_entries = Vec::new();
    archive_entries.push(ArchiveEntry {
        path: String::from("export.json"),
        data: ArchiveData::Bytes(export_text),
    });
    archive_entries.push(ArchiveEntry {
        path: String::from("redaction.json"),
        data: ArchiveData::Bytes(redaction_text),
    });
    for (relative, prepared) in bundle_entries {
        manifest_entries.push(json!({
            "path": format!("bundle/{relative}"),
            "bytes": prepared.byte_len(),
            "sha256": prepared.sha256(),
        }));
        archive_entries.push(ArchiveEntry {
            path: format!("bundle/{relative}"),
            data: prepared.into_archive_data(),
        });
    }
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
    let manifest_bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest)
            .map_err(|error| schema_error(format!("serialize export manifest: {error}")))?
    )
    .into_bytes();
    archive_entries.push(ArchiveEntry {
        path: String::from("EXPORT-MANIFEST.json"),
        data: ArchiveData::Bytes(manifest_bytes),
    });
    Ok((archive_entries, export_json))
}

/// Build the deterministic redacted schema-v2 export archive bytes for a sealed v2 bundle.
pub fn build_export_archive(
    evidence_root: &Path,
    run_id: &str,
    options: &ExportOptions,
    redactor: &Redactor,
    now_unix: u64,
) -> Result<(Vec<u8>, Value), StageError> {
    let (entries, export_json) =
        build_export_archive_entries(evidence_root, run_id, options, redactor, now_unix)?;
    let items: Vec<&ArchiveEntry> = entries.iter().collect();
    let mut out = Vec::new();
    write_tar_gz_items(&mut out, items)?;
    Ok((out, export_json))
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
        let Some(first) = bundles.into_iter().next() else {
            return Err(archive_error(
                ErrorCode::ConfigBundleMissing,
                "no sealed evidence bundle found",
            ));
        };
        if let Some(error) = first.error {
            return Err(integrity_error(format!(
                "evidence bundle {} metadata is unreadable or invalid: {error}",
                first.path.display()
            )));
        }
        first.run_id
    } else {
        run_id.to_owned()
    };
    let mut candidates = Vec::new();
    for mode in stage_core_mode_all() {
        let path = evidence_root.join("runs").join(mode.as_str()).join(&id);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => candidates.push(path),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(integrity_error(format!(
                    "stat evidence bundle {}: {error}",
                    path.display()
                )))
            }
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
    let (entries, export_json) =
        build_export_archive_entries(evidence_root, run_id, options, redactor, now_unix)?;
    store::write_atomic_user_stream(out, |file| {
        let items: Vec<&ArchiveEntry> = entries.iter().collect();
        write_tar_gz_items(file, items)
    })?;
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

    // Re-run redaction on every text/json file before any document validation.
    let mut bundle_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (name, bytes) in &by_name {
        let Some(relative) = name.strip_prefix("bundle/") else {
            continue;
        };
        if !safe_relative(relative) {
            return Err(integrity_error(format!(
                "import bundle path is invalid: '{relative}'"
            )));
        }
        if relative == "integrity.json" || relative == "import.json" {
            continue;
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
    // Validate every JSON/NDJSON document before creating any staging path.
    for (relative, bytes) in &bundle_files {
        if relative.ends_with(".json") {
            let _: Value = serde_json::from_slice(bytes)
                .map_err(|error| schema_error(format!("import {relative} json: {error}")))?;
        } else if relative == "events.ndjson" {
            for line in String::from_utf8_lossy(bytes).lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let _: Value = serde_json::from_str(line.trim())
                    .map_err(|error| schema_error(format!("import event line: {error}")))?;
            }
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
    let run: RunRecord = serde_json::from_value(run_value.clone())
        .map_err(|error| schema_error(format!("import run.json shape: {error}")))?;
    let original_run_id = run.run_id.clone();
    let (_, archive_hash) = stream_file_sha256(archive_path)?;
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

    // Rewrite run_id and redact everything in memory before touching the target root.
    let mut prepared: BTreeMap<String, Vec<u8>> = BTreeMap::new();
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
        prepared.insert(relative, rewritten);
    }
    // Normalize run.files to drop stale measurements reference when absent.
    let run_bytes = prepared
        .get("run.json")
        .ok_or_else(|| schema_error("import bundle missing run.json"))?;
    let mut run_value: Value = serde_json::from_slice(run_bytes)
        .map_err(|error| schema_error(format!("staged run.json: {error}")))?;
    if let Some(object) = run_value.as_object_mut() {
        if !prepared.contains_key("measurements.json") {
            if let Some(files) = object.get_mut("files").and_then(Value::as_object_mut) {
                files.remove("measurements");
            }
        }
    }
    let run: RunRecord = serde_json::from_value(run_value.clone())
        .map_err(|error| schema_error(format!("import run.json shape: {error}")))?;
    if run.run_id != new_run_id {
        return Err(schema_error("import run.json run_id rewrite failed"));
    }
    let mut run_text = serde_json::to_string_pretty(&run_value)
        .map_err(|error| schema_error(format!("serialize staged run.json: {error}")))?;
    run_text.push('\n');
    prepared.insert(String::from("run.json"), run_text.into_bytes());
    if let Some(measurements) = prepared.get("measurements.json") {
        let doc: stage_core::evidence_v2::MeasurementsDocument =
            serde_json::from_slice(measurements)
                .map_err(|error| schema_error(format!("import measurements.json: {error}")))?;
        doc.validate(&new_run_id)?;
    }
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
    prepared.insert(String::from("import.json"), import_text.into_bytes());

    // All documents validated and rewritten in memory; now create staging.
    if staging_dir.exists() {
        return Err(integrity_error(
            "import staging directory already exists; retry",
        ));
    }
    let mut staging_guard = StagingCleanupGuard {
        path: &staging_dir,
        armed: true,
    };
    store::ensure_private_dir(&staging_dir)?;
    let write_result: Result<(), StageError> = (|| {
        for (relative, bytes) in &prepared {
            store::write_atomic_private(&staging_dir.join(relative), bytes, 0o600)?;
        }
        Ok(())
    })();
    write_result?;
    let published = publish_staging_bundle(target_root, &staging_dir, &new_run_id, run.mode)?;
    staging_guard.armed = false;
    let verified = match verify_bundle(&published) {
        Ok(verified) => verified,
        Err(error) => {
            if let Err(cleanup_error) = store::remove_dir_all_if_exists(&published) {
                eprintln!(
                    "stage-platform: cleanup unauthorized import published bundle {}: {}",
                    published.display(),
                    cleanup_error.message
                );
            }
            return Err(error);
        }
    };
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

struct StagingCleanupGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl Drop for StagingCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            cleanup_failed_staging(self.path);
        }
    }
}

fn cleanup_failed_staging(staging_dir: &Path) {
    if staging_dir.exists() {
        if let Err(cleanup_error) = store::remove_dir_all_if_exists(staging_dir) {
            eprintln!(
                "stage-platform: cleanup failed import staging {}: {}",
                staging_dir.display(),
                cleanup_error.message
            );
        }
    }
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
    let entries: Vec<(String, Vec<u8>)> = entries;
    store::write_atomic_user_stream(out_path, |file| {
        let items: Vec<&(String, Vec<u8>)> = entries.iter().collect();
        write_tar_gz_items(file, items)
    })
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
        let (bytes, sha256) = stream_file_sha256(&staging_dir.join(relative))?;
        entries.push(json!({
            "path": relative,
            "bytes": bytes,
            "sha256": sha256,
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
