//! Deterministic redacted evidence export/import and doctor diagnostic archives.
//!
//! Archives are uncompressed deterministic POSIX ustar files wrapped in a gzip stream
//! with mtime 0. All writes go through `evidence_v2` durable primitives.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::{
    self, format_run_id, format_timestamp, parse_timestamp, verify_bundle, ArtifactManifest,
    ArtifactPrivacy, ImportRecord, RunRecord, EVIDENCE_SCHEMA_VERSION,
};
use stage_core::redact::{
    LeakClass, LeakScanner, RedactionReport, Redactor, ScrubCarry, REDACTION_RULES_VERSION,
};

use crate::store;

pub const EXPORT_SCHEMA_VERSION: u32 = 2;
pub const EXPORT_MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
pub const EXPORT_MAX_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
pub const EXPORT_MAX_FILES: usize = 2048;
pub const EXPORT_MAX_EVENTS_DEFAULT: usize = 50;
pub const EXPORT_MAX_JSON_BYTES: u64 = 8 * 1024 * 1024;
const STREAM_READ_CHUNK_BYTES: usize = 32 * 1024;
const STREAM_BLOCK_BYTES: usize = 32 * 1024;
const STREAM_CARRY_BYTES: usize = 16 * 1024;

/// Read, block and carry sizes of the streaming text redactor. Production uses
/// [`StreamSizes::PRODUCTION`]; tests use small values with the same invariants so a cut can
/// be forced at every byte offset without padding the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StreamSizes {
    read_chunk: usize,
    /// Pending text is cut once it holds at least `block + carry` bytes.
    block: usize,
    /// Trailing window left unflushed when cutting.
    carry: usize,
}

impl StreamSizes {
    const PRODUCTION: Self = Self {
        read_chunk: STREAM_READ_CHUNK_BYTES,
        block: STREAM_BLOCK_BYTES,
        carry: STREAM_CARRY_BYTES,
    };

    /// The first cut happens once two read chunks are pending; the invariant makes its
    /// candidate exactly `block + carry`.
    const fn first_cut_is_block_plus_carry(self) -> bool {
        self.carry <= self.read_chunk && 2 * self.read_chunk - self.carry == self.block + self.carry
    }

    /// Smallest valid `max_pending`: one cut window plus a read.
    const fn min_pending(self) -> usize {
        self.block + self.carry + self.read_chunk
    }
}
/// Default validated cap on unflushed text held while looking for a safe cut.
pub const STREAM_MAX_PENDING_BYTES_DEFAULT: usize = 1024 * 1024;
const STREAM_MAX_PENDING_BYTES_MIN: usize = StreamSizes::PRODUCTION.min_pending();
const _: () = assert!(StreamSizes::PRODUCTION.first_cut_is_block_plus_carry());
const _: () = assert!(STREAM_MAX_PENDING_BYTES_MIN <= STREAM_MAX_PENDING_BYTES_DEFAULT);
const STREAM_MAX_PENDING_BYTES_MAX: usize = 64 * 1024 * 1024;
const NDJSON_MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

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
    /// Cap on unflushed text held while streaming redaction (validated on use).
    pub stream_max_pending_bytes: usize,
}

impl ExportOptions {
    fn validate(&self) -> Result<(), StageError> {
        if !(STREAM_MAX_PENDING_BYTES_MIN..=STREAM_MAX_PENDING_BYTES_MAX)
            .contains(&self.stream_max_pending_bytes)
        {
            return Err(config_error(format!(
                "stream_max_pending_bytes {} is outside {STREAM_MAX_PENDING_BYTES_MIN}..={STREAM_MAX_PENDING_BYTES_MAX}",
                self.stream_max_pending_bytes
            )));
        }
        Ok(())
    }
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            format: ExportFormat::Bundle,
            include_logs: false,
            include_artifacts: false,
            include_visual: false,
            include_events: EXPORT_MAX_EVENTS_DEFAULT,
            stream_max_pending_bytes: STREAM_MAX_PENDING_BYTES_DEFAULT,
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

struct TarStream<R: Read> {
    reader: R,
    consumed: u64,
    total: u64,
    files: usize,
    seen: BTreeSet<String>,
    finished: bool,
}

impl<R: Read> TarStream<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            consumed: 0,
            total: 0,
            files: 0,
            seen: BTreeSet::new(),
            finished: false,
        }
    }

    fn next_header(&mut self) -> Result<Option<(String, u64)>, StageError> {
        if self.finished {
            return Ok(None);
        }
        let limit = EXPORT_MAX_DECOMPRESSED_BYTES;
        let mut header = [0u8; 512];
        let filled = read_up_to(&mut self.reader, &mut header, &mut self.consumed, limit)?;
        if filled == 0 {
            self.finished = true;
            return Ok(None);
        }
        if filled < 512 {
            return Err(integrity_error("archive header is truncated"));
        }
        if header.iter().all(|byte| *byte == 0) {
            self.finished = true;
            return Ok(None);
        }
        let name_raw = &header[..100];
        let name_end = name_raw
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(name_raw.len());
        let name = std::str::from_utf8(&name_raw[..name_end])
            .map_err(|_| schema_error("archive path is not valid UTF-8"))?;
        let prefix_raw = &header[345..500];
        let prefix_end = prefix_raw
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(prefix_raw.len());
        let prefix = std::str::from_utf8(&prefix_raw[..prefix_end])
            .map_err(|_| schema_error("archive prefix is not valid UTF-8"))?;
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
        self.total = self.total.saturating_add(size);
        if self.total > EXPORT_MAX_DECOMPRESSED_BYTES {
            return Err(integrity_error("archive exceeds decompressed size limit"));
        }
        if self.files >= EXPORT_MAX_FILES {
            return Err(integrity_error("archive exceeds file count limit"));
        }
        self.files += 1;
        if !self.seen.insert(path.clone()) {
            return Err(integrity_error(format!(
                "archive contains duplicate path '{path}'"
            )));
        }
        Ok(Some((path, size)))
    }

    fn stream_entry<F>(
        &mut self,
        path: &str,
        size: u64,
        mut consume: F,
    ) -> Result<(u64, String), StageError>
    where
        F: FnMut(&[u8]) -> Result<(), StageError>,
    {
        use sha2::{Digest, Sha256};
        let limit = EXPORT_MAX_DECOMPRESSED_BYTES;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut remaining = size;
        while remaining > 0 {
            let want = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
            let read = self
                .reader
                .read(&mut buffer[..want])
                .map_err(|error| integrity_error(format!("archive read failed: {error}")))?;
            if read == 0 {
                return Err(integrity_error(format!(
                    "archive entry '{path}' is truncated"
                )));
            }
            self.consumed = self.consumed.saturating_add(read as u64);
            if self.consumed > limit {
                return Err(integrity_error("archive exceeds decompressed size limit"));
            }
            hasher.update(&buffer[..read]);
            consume(&buffer[..read])?;
            remaining = remaining.saturating_sub(read as u64);
        }
        let pad = ((512 - (size % 512)) % 512) as usize;
        if pad > 0 {
            let mut padding = [0u8; 512];
            read_exact_or_error(
                &mut self.reader,
                &mut padding[..pad],
                &mut self.consumed,
                limit,
                "padding",
            )?;
        }
        let digest = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok((size, digest))
    }

    fn skip_entry(&mut self, path: &str, size: u64) -> Result<(), StageError> {
        self.stream_entry(path, size, |_| Ok(())).map(|_| ())
    }

    fn read_entry_vec(
        &mut self,
        path: &str,
        size: u64,
        max_bytes: u64,
    ) -> Result<Vec<u8>, StageError> {
        if size > max_bytes {
            return Err(integrity_error(format!(
                "archive entry '{path}' exceeds size limit"
            )));
        }
        let size_usize = usize::try_from(size)
            .map_err(|_| integrity_error("archive entry size does not fit memory"))?;
        let mut bytes = Vec::with_capacity(size_usize);
        self.stream_entry(path, size, |chunk| {
            bytes.extend_from_slice(chunk);
            Ok(())
        })?;
        Ok(bytes)
    }
}

fn finish_tar_gz<R: Read>(reader: &mut R, consumed: &mut u64) -> Result<(), StageError> {
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| integrity_error(format!("archive gzip is invalid: {error}")))?;
        if read == 0 {
            break;
        }
        *consumed = consumed.saturating_add(read as u64);
        if *consumed > EXPORT_MAX_DECOMPRESSED_BYTES {
            return Err(integrity_error(
                "archive decompressed data exceeds size limit",
            ));
        }
    }
    Ok(())
}

fn parse_tar_reader<R: Read>(
    reader: &mut R,
    consumed: &mut u64,
) -> Result<Vec<(String, Vec<u8>)>, StageError> {
    let mut stream = TarStream::new(reader);
    let mut entries = Vec::new();
    while let Some((path, size)) = stream.next_header()? {
        let bytes = stream.read_entry_vec(&path, size, EXPORT_MAX_DECOMPRESSED_BYTES)?;
        entries.push((path, bytes));
    }
    *consumed = stream.consumed;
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
    finish_tar_gz(&mut decoder, &mut consumed)?;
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

fn read_json_bounded(path: &Path, label: &str) -> Result<Vec<u8>, StageError> {
    let meta = fs::metadata(path)
        .map_err(|error| integrity_error(format!("read evidence JSON '{label}': {error}")))?;
    if meta.len() > EXPORT_MAX_JSON_BYTES {
        return Err(integrity_error(format!(
            "evidence JSON '{label}' exceeds the validated size limit of {EXPORT_MAX_JSON_BYTES} bytes"
        )));
    }
    let file = fs::File::open(path)
        .map_err(|error| integrity_error(format!("read evidence JSON '{label}': {error}")))?;
    let mut limited = BufReader::new(file).take(EXPORT_MAX_JSON_BYTES + 1);
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| integrity_error(format!("read evidence JSON '{label}': {error}")))?;
    if bytes.len() as u64 > EXPORT_MAX_JSON_BYTES {
        return Err(integrity_error(format!(
            "evidence JSON '{label}' exceeds the validated size limit of {EXPORT_MAX_JSON_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

/// Incremental scan that records positions where the pending text may be cut without
/// changing the redaction result.
///
/// Every redaction rule is line-local, so a cut right after `\n` is always safe. Inside a
/// line a cut is offered only at the start of a whitespace-separated token when: no quoted
/// value is open, the preceding token cannot be the key half of a `key value` / `key: value`
/// / `bearer token` rule, and (checked at cut time) no literal needle (known secret, home
/// path, rewritten path) straddles the position. Only a quote that opens a value (directly
/// after a keyish token or after its `:`/`=`) counts: an apostrophe in prose (`don't`) never
/// suppresses cuts.
#[derive(Default)]
struct CutScan {
    pos: usize,
    quote: Option<u8>,
    /// A `#` token started on this line: its remainder is a comment, which a pending key must
    /// not mistake for the value, so no in-line cut is offered until the line ends.
    in_comment: bool,
    keyish_before_comment: bool,
    /// Inside a YAML list under a key: every `-` item on its own line is a value position.
    list_active: bool,
    line_first: bool,
    /// Leading whitespace bytes seen on this line, and the indent of its first token.
    line_ws: usize,
    cur_indent: usize,
    /// A block-scalar header (`|`, `>`) followed a key on a line at this indent: the lines
    /// more indented than it (from the next line on) are the value, so no in-line cut is
    /// offered inside them.
    block_pending: Option<usize>,
    block: Option<usize>,
    /// The line holds a multi-token rule (`Authorization`, `Cookie`, a command that takes
    /// `-p <password>`, a PEM marker): no in-line cut for the rest of the line.
    no_cut: bool,
    /// Between a PEM `BEGIN` and `END` marker: key material lines carry no in-line cuts.
    in_pem: bool,
    /// A `-----BEGIN` marker was seen on this line (`in_pem` waits for `PRIVATE`).
    begin_on_line: bool,
    /// Offset of the current line's first byte in the pending text.
    line_start: usize,
    in_ws: bool,
    tok_start: Option<usize>,
    prev_keyish: bool,
    cuts: std::collections::VecDeque<usize>,
}

fn is_block_header_bytes(token: &[u8]) -> bool {
    matches!(token.first(), Some(b'|' | b'>'))
        && token[1..]
            .iter()
            .all(|byte| matches!(byte, b'+' | b'-') || byte.is_ascii_digit())
}

fn token_is_keyish(token: &[u8]) -> bool {
    if matches!(token.last(), Some(b':' | b'=')) {
        return true;
    }
    let lower = token.to_ascii_lowercase();
    if matches!(token, b"-u" | b"--user" | b"-p") {
        return true;
    }
    const WORDS: [&[u8]; 14] = [
        b"basic",
        b"digest",
        b"negotiate",
        b"ntlm",
        b"cookie",
        b"credential",
        b"password",
        b"passwd",
        b"secret",
        b"token",
        b"bearer",
        b"authorization",
        b"api",
        b"key",
    ];
    WORDS
        .iter()
        .any(|word| lower.windows(word.len()).any(|window| window == *word))
}

impl CutScan {
    /// A finished token decides whether the next one may be a value. A YAML list marker
    /// (`-`) is transparent: `key:` / `- value` still has the key pending.
    fn end_token(&mut self, token: &[u8]) {
        if self.prev_keyish && is_block_header_bytes(token) {
            self.block_pending = Some(self.cur_indent);
        }
        let lower = token.to_ascii_lowercase();
        let has = |word: &[u8]| lower.windows(word.len()).any(|window| window == word);
        // Only a private-key block holds secret lines; a certificate or public key does not.
        if has(b"-----begin") {
            self.begin_on_line = true;
        }
        if self.begin_on_line && has(b"private") {
            self.in_pem = true;
        }
        if has(b"-----end") {
            self.in_pem = false;
        }
        // `<tool> login … -p <pw>` needs the word before `login`: retract the in-line cuts
        // offered earlier on this line (an emitted cut is at least `carry` bytes back).
        if has(b"login") {
            let line_start = self.line_start;
            self.cuts.retain(|cut| *cut <= line_start);
        }
        const COMMANDS: [&[u8]; 8] = [
            b"login",
            b"mysql",
            b"mariadb",
            b"psql",
            b"sshpass",
            b"mongo",
            b"redis-cli",
            b"pg_",
        ];
        if has(b"authorization")
            || has(b"cookie")
            || has(b"-----")
            // Contained, not prefixed: `"mysql`, `/usr/bin/mysql` (fewer cuts is always safe).
            || COMMANDS.iter().any(|word| has(word))
        {
            self.no_cut = true;
        }
        if token != b"-" {
            self.prev_keyish = token_is_keyish(token);
        }
    }

    fn advance(&mut self, pending: &[u8]) {
        while self.pos < pending.len() {
            let i = self.pos;
            let byte = pending[i];
            if byte == b'\n' {
                if let Some(start) = self.tok_start.take() {
                    self.end_token(&pending[start..i]);
                }
                if self.in_comment {
                    // A comment line is transparent to a pending key.
                    self.prev_keyish = self.keyish_before_comment;
                }
                // The key state, like an open quoted value, continues on the next line (the
                // redactor carries both): newline cuts stay safe, in-line cuts at a value
                // start do not. A blank line keeps it.
                self.in_ws = true;
                self.in_comment = false;
                self.no_cut = false;
                self.begin_on_line = false;
                self.line_start = i + 1;
                self.line_first = true;
                self.line_ws = 0;
                if let Some(indent) = self.block_pending.take() {
                    self.block = Some(indent);
                }
                self.cuts.push_back(i + 1);
            } else if byte.is_ascii_whitespace() {
                if let Some(start) = self.tok_start.take() {
                    self.end_token(&pending[start..i]);
                }
                if self.line_first {
                    self.line_ws += 1;
                }
                self.in_ws = true;
            } else {
                if self.tok_start.is_none() {
                    if self.line_first {
                        self.cur_indent = self.line_ws;
                        match self.block {
                            Some(indent) if self.line_ws > indent => self.no_cut = true,
                            _ => self.block = None,
                        }
                    }
                    if self.line_first && !self.in_comment && byte != b'#' {
                        if byte == b'-' && (self.list_active || self.prev_keyish) {
                            self.list_active = true;
                            self.prev_keyish = true;
                        } else {
                            self.list_active = false;
                        }
                    }
                    self.line_first = false;
                    if byte == b'#' && self.quote.is_none() && !self.in_comment {
                        self.in_comment = true;
                        self.keyish_before_comment = self.prev_keyish;
                    }
                    if self.in_ws
                        && self.quote.is_none()
                        && !self.prev_keyish
                        && !self.in_comment
                        && !self.no_cut
                        && !self.in_pem
                    {
                        self.cuts.push_back(i);
                    }
                    self.tok_start = Some(i);
                }
                self.in_ws = false;
                if let Some(open) = self.quote {
                    if byte == open {
                        self.quote = None;
                    }
                } else if byte == b'"' || byte == b'\'' {
                    let start = self.tok_start.unwrap_or(i);
                    let opens_value = if i == start {
                        self.prev_keyish
                    } else {
                        matches!(pending[i - 1], b':' | b'=') && token_is_keyish(&pending[start..i])
                    };
                    if opens_value {
                        self.quote = Some(byte);
                    }
                }
            }
            self.pos += 1;
        }
    }

    fn rebase(&mut self, cut: usize) {
        self.pos = self.pos.saturating_sub(cut);
        self.tok_start = self.tok_start.map(|start| start.saturating_sub(cut));
        self.line_start = self.line_start.saturating_sub(cut);
        while self.cuts.front().is_some_and(|front| *front <= cut) {
            self.cuts.pop_front();
        }
        for entry in &mut self.cuts {
            *entry -= cut;
        }
    }
}

struct StreamTextRedactor<'a> {
    redactor: &'a Redactor,
    paths: Option<&'a BTreeMap<String, String>>,
    host_key: Option<&'a str>,
    pending: Vec<u8>,
    scan: CutScan,
    carry: ScrubCarry,
    max_pending: usize,
    needle_window: usize,
    sizes: StreamSizes,
}

impl<'a> StreamTextRedactor<'a> {
    fn new(
        redactor: &'a Redactor,
        paths: Option<&'a BTreeMap<String, String>>,
        max_pending: usize,
    ) -> Self {
        let path_needle = paths.map_or(0, |map| map.keys().map(String::len).fold(0, usize::max));
        Self {
            redactor,
            paths,
            host_key: None,
            pending: Vec::new(),
            scan: CutScan::default(),
            carry: ScrubCarry::new(),
            max_pending,
            needle_window: redactor.max_literal_len().max(path_needle),
            sizes: StreamSizes::PRODUCTION,
        }
    }

    fn with_host_key(mut self, host_key: Option<&'a str>) -> Self {
        self.host_key = host_key.filter(|s| !s.is_empty());
        if let Some(hk) = self.host_key {
            self.needle_window = self.needle_window.max(hk.len());
        }
        self
    }

    #[cfg(test)]
    fn with_sizes(mut self, sizes: StreamSizes) -> Self {
        self.sizes = sizes;
        self
    }

    fn transform_counted(&mut self, text: &str, counts: &mut BTreeMap<String, u64>) -> String {
        let rewritten = match self.paths {
            Some(map) => rewrite_paths_in_text(text, map),
            None => text.to_owned(),
        };
        let without_host_key = scrub_host_key_text(&rewritten, self.host_key, counts);
        let (out, local) = self
            .redactor
            .scrub_str_counted_carrying(&without_host_key, &mut self.carry);
        merge_counts(counts, local);
        out
    }

    /// True when a literal needle (which may contain whitespace) covers the cut position.
    /// Compared on raw bytes: a window edge may fall inside a multi-byte character.
    fn needle_straddles(&self, cut: usize) -> bool {
        let reach = self.needle_window;
        if reach == 0 {
            return false;
        }
        let start = cut.saturating_sub(reach);
        let end = (cut + reach).min(self.pending.len());
        let window = &self.pending[start..end];
        let split = cut - start;
        let mut needles: Vec<&str> = self.redactor.literal_needles();
        if let Some(hk) = self.host_key {
            needles.push(hk);
        }
        if let Some(map) = self.paths {
            needles.extend(map.keys().map(String::as_str));
        }
        needles.iter().any(|needle| {
            let needle = needle.as_bytes();
            !needle.is_empty()
                && window
                    .windows(needle.len())
                    .enumerate()
                    .any(|(at, found)| found == needle && at < split && at + needle.len() > split)
        })
    }

    fn next_cut(&mut self, candidate: usize) -> Option<usize> {
        // Keep one cut at or below the candidate (the best) plus every later one.
        while self.scan.cuts.len() > 1 && self.scan.cuts.get(1).is_some_and(|c| *c <= candidate) {
            self.scan.cuts.pop_front();
        }
        let best = *self.scan.cuts.front()?;
        if best == 0 || best > candidate {
            return None;
        }
        if self.needle_straddles(best) {
            self.scan.cuts.pop_front();
            return None;
        }
        Some(best)
    }

    fn push_bytes<W: Write>(
        &mut self,
        chunk: &[u8],
        counts: &mut BTreeMap<String, u64>,
        writer: &mut W,
    ) -> Result<(), StageError> {
        self.pending.extend_from_slice(chunk);
        self.scan.advance(&self.pending);
        while self.pending.len() >= self.sizes.block + self.sizes.carry {
            let candidate = self.pending.len() - self.sizes.carry;
            let Some(cut) = self.next_cut(candidate) else {
                break;
            };
            let left = String::from_utf8_lossy(&self.pending[..cut]).into_owned();
            let out = self.transform_counted(&left, counts);
            writer
                .write_all(out.as_bytes())
                .map_err(|error| archive_io_error("write streamed redacted text", error))?;
            self.pending.drain(..cut);
            self.scan.rebase(cut);
        }
        if self.pending.len() > self.max_pending {
            return Err(integrity_error(format!(
                "text without a safe redaction boundary exceeds the validated size limit of {} bytes",
                self.max_pending
            )));
        }
        Ok(())
    }

    fn finish<W: Write>(
        &mut self,
        counts: &mut BTreeMap<String, u64>,
        writer: &mut W,
    ) -> Result<(), StageError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&self.pending).into_owned();
        let out = self.transform_counted(&text, counts);
        self.pending.clear();
        writer
            .write_all(out.as_bytes())
            .map_err(|error| archive_io_error("write streamed redacted text", error))?;
        Ok(())
    }
}

fn scrub_host_key_text(
    text: &str,
    host_key: Option<&str>,
    counts: &mut BTreeMap<String, u64>,
) -> String {
    let Some(hk) = host_key.filter(|s| !s.is_empty()) else {
        return text.to_owned();
    };
    if !text.contains(hk) {
        return text.to_owned();
    }
    let occurrences = text.matches(hk).count() as u64;
    *counts.entry(String::from("host_key")).or_insert(0) += occurrences;
    text.replace(hk, "<REDACTED>")
}

fn scrub_host_key_value(
    value: &mut Value,
    host_key: Option<&str>,
    counts: &mut BTreeMap<String, u64>,
) {
    let Some(hk) = host_key.filter(|s| !s.is_empty()) else {
        return;
    };
    match value {
        Value::String(text) => {
            if text.contains(hk) {
                let occurrences = text.matches(hk).count() as u64;
                *counts.entry(String::from("host_key")).or_insert(0) += occurrences;
                *text = text.replace(hk, "<REDACTED>");
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_host_key_value(item, Some(hk), counts);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                scrub_host_key_value(item, Some(hk), counts);
            }
        }
        _ => {}
    }
}

fn extract_host_key(bundle_dir: &Path) -> Result<Option<String>, StageError> {
    let fp_path = bundle_dir.join("fingerprint.json");
    let bytes = read_json_bounded(&fp_path, "fingerprint.json")?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|error| {
        schema_error(format!(
            "export json file 'fingerprint.json' is invalid: {error}"
        ))
        .with_details(json!({"reason": "malformed"}))
    })?;
    let host_key = value
        .get("extensions")
        .and_then(|ext| ext.get("host_key"))
        .ok_or_else(|| {
            schema_error("fingerprint.json is missing extensions.host_key")
                .with_details(json!({"reason": "malformed"}))
        })?;
    let Some(obj) = host_key.as_object() else {
        return Err(
            schema_error("fingerprint.json extensions.host_key must be an object")
                .with_details(json!({"reason": "malformed"})),
        );
    };
    let Some(state) = obj.get("state").and_then(Value::as_str) else {
        return Err(
            schema_error("fingerprint.json extensions.host_key is missing string state")
                .with_details(json!({"reason": "malformed"})),
        );
    };
    match state {
        "unprobed" => {
            if obj.contains_key("value") {
                return Err(schema_error(
                    "fingerprint.json extensions.host_key unprobed state must not carry a value",
                )
                .with_details(json!({"reason": "malformed"})));
            }
            Ok(None)
        }
        "observed" => {
            let Some(raw) = obj.get("value").and_then(Value::as_str) else {
                return Err(schema_error(
                    "fingerprint.json extensions.host_key observed value must be a string",
                )
                .with_details(json!({"reason": "malformed"})));
            };
            if raw.trim().is_empty() {
                return Err(schema_error(
                    "fingerprint.json extensions.host_key observed value must not be empty",
                )
                .with_details(json!({"reason": "malformed"})));
            }
            Ok(Some(raw.to_owned()))
        }
        other => Err(schema_error(format!(
            "fingerprint.json extensions.host_key has unknown state '{other}'"
        ))
        .with_details(json!({"reason": "malformed"}))),
    }
}

fn leak_gate_error(class: LeakClass, entry: &str) -> StageError {
    StageError::new(
        ErrorCode::HarnessEvidenceRedactionFailed,
        Phase::Report,
        format!("output leak gate rejected export ({})", class.as_str()),
    )
    .with_details(json!({
        "reason": "canary_detected",
        "class": class.as_str(),
        "entry": entry,
    }))
}

struct LeakGateWriter<'a, W: Write> {
    inner: &'a mut W,
    scanner: &'a mut LeakScanner,
    hit: Option<LeakClass>,
}

impl<W: Write> Write for LeakGateWriter<'_, W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        if let Some(class) = self.scanner.push(buffer) {
            self.hit = Some(class);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "output leak gate rejected entry",
            ));
        }
        // Write the entire buffer before returning so callers using `Write::write_all` never
        // re-push the unwritten tail into `self.scanner` and corrupt its carry state.
        self.inner.write_all(buffer)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
fn stream_text_redacted<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    redactor: &Redactor,
    paths: Option<&BTreeMap<String, String>>,
    max_pending: usize,
    counts: &mut BTreeMap<String, u64>,
) -> Result<(), StageError> {
    stream_text_redacted_with_host_key(reader, writer, redactor, paths, None, max_pending, counts)
}

fn stream_text_redacted_with_host_key<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    redactor: &Redactor,
    paths: Option<&BTreeMap<String, String>>,
    host_key: Option<&str>,
    max_pending: usize,
    counts: &mut BTreeMap<String, u64>,
) -> Result<(), StageError> {
    let mut state = StreamTextRedactor::new(redactor, paths, max_pending).with_host_key(host_key);
    let mut buffer = [0u8; STREAM_READ_CHUNK_BYTES];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| archive_io_error("read streamed redaction source", error))?;
        if read == 0 {
            break;
        }
        state.push_bytes(&buffer[..read], counts, writer)?;
    }
    state.finish(counts, writer)
}

fn stream_ndjson_export<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    ctx: &ExportStreamContext<'_>,
    skip_lines: usize,
    counts: &mut BTreeMap<String, u64>,
) -> Result<(), StageError> {
    struct Processor<'a> {
        redactor: &'a Redactor,
        paths: &'a BTreeMap<String, String>,
        host_key: Option<&'a str>,
        now_unix: u64,
        skip_lines: usize,
        seen_lines: usize,
        pending: Vec<u8>,
    }
    impl Processor<'_> {
        fn process_line<W: Write>(
            &mut self,
            line: &[u8],
            counts: &mut BTreeMap<String, u64>,
            writer: &mut W,
        ) -> Result<(), StageError> {
            let trimmed = line
                .iter()
                .position(|byte| !byte.is_ascii_whitespace())
                .map(|start| {
                    let end = line
                        .iter()
                        .rposition(|byte| !byte.is_ascii_whitespace())
                        .map(|index| index + 1)
                        .unwrap_or(start);
                    &line[start..end]
                });
            let Some(trimmed) = trimmed else {
                return Ok(());
            };
            self.seen_lines = self.seen_lines.saturating_add(1);
            if self.seen_lines <= self.skip_lines {
                return Ok(());
            }
            let text = std::str::from_utf8(trimmed).map_err(|error| {
                schema_error(format!("export ndjson line is not UTF-8: {error}"))
            })?;
            let mut value: Value = serde_json::from_str(text)
                .map_err(|error| schema_error(format!("export ndjson line: {error}")))?;
            scrub_host_key_value(&mut value, self.host_key, counts);
            rewrite_path_refs(&mut value, self.paths);
            let (scrubbed, report) = self.redactor.scrub_with_report(&value, self.now_unix);
            merge_counts(counts, report.counts_by_rule);
            let mut out = serde_json::to_string(&scrubbed).map_err(|error| {
                schema_error(format!("serialize exported ndjson line: {error}"))
            })?;
            out.push('\n');
            writer
                .write_all(out.as_bytes())
                .map_err(|error| archive_io_error("write exported ndjson line", error))
        }
    }
    let mut processor = Processor {
        redactor: ctx.redactor,
        paths: ctx.path_map,
        host_key: ctx.host_key,
        now_unix: ctx.now_unix,
        skip_lines,
        seen_lines: 0,
        pending: Vec::new(),
    };
    let mut buffer = [0u8; STREAM_READ_CHUNK_BYTES];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| archive_io_error("read ndjson export source", error))?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        let mut start = 0usize;
        for (index, byte) in chunk.iter().enumerate() {
            if *byte == b'\n' {
                processor.pending.extend_from_slice(&chunk[start..=index]);
                if processor.pending.len() > NDJSON_MAX_LINE_BYTES {
                    return Err(integrity_error(format!(
                        "ndjson line exceeds the validated size limit of {NDJSON_MAX_LINE_BYTES} bytes"
                    )));
                }
                let mut line = std::mem::take(&mut processor.pending);
                let result = processor.process_line(&line, counts, writer);
                line.clear();
                processor.pending = line;
                result?;
                start = index + 1;
            }
        }
        if start < chunk.len() {
            processor.pending.extend_from_slice(&chunk[start..]);
            if processor.pending.len() > NDJSON_MAX_LINE_BYTES {
                return Err(integrity_error(format!(
                    "ndjson line exceeds the validated size limit of {NDJSON_MAX_LINE_BYTES} bytes"
                )));
            }
        }
    }
    if !processor.pending.is_empty() {
        let line = std::mem::take(&mut processor.pending);
        processor.process_line(&line, counts, writer)?;
    }
    Ok(())
}

fn count_nonempty_lines(path: &Path) -> Result<usize, StageError> {
    let file = fs::File::open(path).map_err(|error| {
        integrity_error(format!(
            "read ndjson line count {}: {error}",
            path.display()
        ))
    })?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut count = 0usize;
    loop {
        line.clear();
        let read = reader.read_until(b'\n', &mut line).map_err(|error| {
            integrity_error(format!(
                "read ndjson line count {}: {error}",
                path.display()
            ))
        })?;
        if read == 0 {
            break;
        }
        if line.len() > NDJSON_MAX_LINE_BYTES {
            return Err(integrity_error(format!(
                "ndjson line exceeds the validated size limit of {NDJSON_MAX_LINE_BYTES} bytes"
            )));
        }
        if line.iter().any(|byte| !byte.is_ascii_whitespace()) {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

struct ExportStreamContext<'a> {
    redactor: &'a Redactor,
    path_map: &'a BTreeMap<String, String>,
    host_key: Option<&'a str>,
    now_unix: u64,
    max_pending: usize,
}

enum ExportStreamKind {
    RawFile,
    Text,
    Ndjson { skip_lines: usize },
    Json,
}

struct ExportStreamEntry {
    source_path: PathBuf,
    kind: ExportStreamKind,
}

enum PlannedSource {
    Stream(ExportStreamEntry),
    Generated(Vec<u8>),
}

struct PlannedEntry {
    archive_path: String,
    size: u64,
    sha256: String,
    source: PlannedSource,
}

struct ExportPlan {
    entries: Vec<PlannedEntry>,
    export_json: Value,
    path_map: BTreeMap<String, String>,
    host_key: Option<String>,
    now_unix: u64,
    max_pending: usize,
}

struct MeasureWriter {
    bytes: u64,
    hasher: Sha256,
}

impl MeasureWriter {
    fn new() -> Self {
        Self {
            bytes: 0,
            hasher: Sha256::new(),
        }
    }

    fn finish(self) -> (u64, String) {
        let digest = self
            .hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        (self.bytes, digest)
    }
}

impl Write for MeasureWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buffer.len() as u64);
        self.hasher.update(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct CountedWriter<'a, W: Write> {
    inner: &'a mut W,
    written: u64,
    hasher: Sha256,
}

impl<W: Write> Write for CountedWriter<'_, W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.hasher.update(&buffer[..written]);
        self.written = self.written.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn export_json_transformed(
    path: &Path,
    label: &str,
    ctx: &ExportStreamContext<'_>,
    counts: &mut BTreeMap<String, u64>,
) -> Result<Vec<u8>, StageError> {
    let bytes = read_json_bounded(path, label)?;
    let mut value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| schema_error(format!("export json file '{label}' is invalid: {error}")))?;
    if label == "bundle/fingerprint.json" || label == "fingerprint.json" {
        if let Some(extensions) = value.get_mut("extensions").and_then(Value::as_object_mut) {
            extensions.insert(String::from("host_key"), json!({"state": "unprobed"}));
        }
    }
    scrub_host_key_value(&mut value, ctx.host_key, counts);
    rewrite_path_refs(&mut value, ctx.path_map);
    let (scrubbed, report) = ctx.redactor.scrub_with_report(&value, ctx.now_unix);
    merge_counts(counts, report.counts_by_rule);
    let mut text = serde_json::to_string_pretty(&scrubbed)
        .map_err(|error| schema_error(format!("serialize redacted export json: {error}")))?;
    text.push('\n');
    Ok(text.into_bytes())
}

fn measure_export_stream(
    ctx: &ExportStreamContext<'_>,
    entry: &ExportStreamEntry,
    label: &str,
    counts: &mut BTreeMap<String, u64>,
) -> Result<(u64, String), StageError> {
    let mut sink = MeasureWriter::new();
    match entry.kind {
        ExportStreamKind::RawFile => {
            let file = fs::File::open(&entry.source_path)
                .map_err(|error| integrity_error(format!("read bundle file '{label}': {error}")))?;
            let mut reader = BufReader::new(file);
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let read = reader.read(&mut buffer).map_err(|error| {
                    integrity_error(format!("read bundle file '{label}': {error}"))
                })?;
                if read == 0 {
                    break;
                }
                sink.write_all(&buffer[..read]).map_err(|error| {
                    integrity_error(format!("measure bundle file '{label}': {error}"))
                })?;
            }
        }
        ExportStreamKind::Text => {
            let file = fs::File::open(&entry.source_path)
                .map_err(|error| integrity_error(format!("read bundle file '{label}': {error}")))?;
            let mut reader = BufReader::new(file);
            stream_text_redacted_with_host_key(
                &mut reader,
                &mut sink,
                ctx.redactor,
                Some(ctx.path_map),
                ctx.host_key,
                ctx.max_pending,
                counts,
            )?;
        }
        ExportStreamKind::Ndjson { skip_lines } => {
            let file = fs::File::open(&entry.source_path)
                .map_err(|error| integrity_error(format!("read bundle file '{label}': {error}")))?;
            let mut reader = BufReader::new(file);
            stream_ndjson_export(&mut reader, &mut sink, ctx, skip_lines, counts)?;
        }
        ExportStreamKind::Json => {
            let bytes = export_json_transformed(&entry.source_path, label, ctx, counts)?;
            sink.write_all(&bytes).map_err(|error| {
                integrity_error(format!("measure bundle json '{label}': {error}"))
            })?;
        }
    }
    Ok(sink.finish())
}

fn write_export_stream<W: Write>(
    ctx: &ExportStreamContext<'_>,
    entry: &ExportStreamEntry,
    label: &str,
    expected: u64,
    expected_sha256: &str,
    writer: &mut W,
) -> Result<(), StageError> {
    let mut counted = CountedWriter {
        inner: writer,
        written: 0,
        hasher: Sha256::new(),
    };
    let mut ignored_counts = BTreeMap::new();
    match entry.kind {
        ExportStreamKind::RawFile => {
            let file = fs::File::open(&entry.source_path)
                .map_err(|error| integrity_error(format!("read bundle file '{label}': {error}")))?;
            let mut reader = BufReader::new(file);
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let read = reader.read(&mut buffer).map_err(|error| {
                    integrity_error(format!("read bundle file '{label}': {error}"))
                })?;
                if read == 0 {
                    break;
                }
                counted
                    .write_all(&buffer[..read])
                    .map_err(|error| archive_io_error("write archive entry", error))?;
            }
        }
        ExportStreamKind::Text => {
            let file = fs::File::open(&entry.source_path)
                .map_err(|error| integrity_error(format!("read bundle file '{label}': {error}")))?;
            let mut reader = BufReader::new(file);
            stream_text_redacted_with_host_key(
                &mut reader,
                &mut counted,
                ctx.redactor,
                Some(ctx.path_map),
                ctx.host_key,
                ctx.max_pending,
                &mut ignored_counts,
            )?;
        }
        ExportStreamKind::Ndjson { skip_lines } => {
            let file = fs::File::open(&entry.source_path)
                .map_err(|error| integrity_error(format!("read bundle file '{label}': {error}")))?;
            let mut reader = BufReader::new(file);
            stream_ndjson_export(
                &mut reader,
                &mut counted,
                ctx,
                skip_lines,
                &mut ignored_counts,
            )?;
        }
        ExportStreamKind::Json => {
            let bytes =
                export_json_transformed(&entry.source_path, label, ctx, &mut ignored_counts)?;
            counted
                .write_all(&bytes)
                .map_err(|error| archive_io_error("write archive json entry", error))?;
        }
    }
    if counted.written != expected {
        return Err(integrity_error(format!(
            "archive source '{label}' changed while exporting (expected {expected} bytes, wrote {})",
            counted.written
        )));
    }
    let actual_sha256 = format!("{:x}", counted.hasher.finalize());
    if actual_sha256 != expected_sha256 {
        return Err(integrity_error(format!(
            "archive source '{label}' changed while exporting (content hash differs from the measured pass)"
        )));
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
fn build_export_plan(
    evidence_root: &Path,
    run_id: &str,
    options: &ExportOptions,
    redactor: &Redactor,
    now_unix: u64,
) -> Result<ExportPlan, StageError> {
    options.validate()?;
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
        let bytes = read_json_bounded(
            &bundle_dir.join("artifacts/manifest.json"),
            "artifacts/manifest.json",
        )?;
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

    let events_total = if path_map.contains_key("events.ndjson") {
        Some(count_nonempty_lines(&bundle_dir.join("events.ndjson"))?)
    } else {
        None
    };
    let events_included = match events_total {
        Some(total) => options.include_events.min(total),
        None => 0,
    };

    let mut stream_entries: BTreeMap<String, ExportStreamEntry> = BTreeMap::new();
    if let Some(total) = events_total {
        stream_entries.insert(
            String::from("bundle/events.ndjson"),
            ExportStreamEntry {
                source_path: bundle_dir.join("events.ndjson"),
                kind: ExportStreamKind::Ndjson {
                    skip_lines: total - events_included,
                },
            },
        );
    }

    for relative in &paths {
        let new_relative = path_map
            .get(relative)
            .cloned()
            .ok_or_else(|| integrity_error(format!("missing path mapping for '{relative}'")))?;
        if relative == "integrity.json"
            || relative == "import.json"
            || relative == "events.ndjson"
            || relative == "artifacts/manifest.json"
        {
            continue;
        }
        if relative.starts_with("artifacts/") {
            if !kept_artifact_paths.contains(relative) {
                continue;
            }
            let kind = if is_text_path(relative) {
                ExportStreamKind::Text
            } else {
                ExportStreamKind::RawFile
            };
            stream_entries.insert(
                format!("bundle/{new_relative}"),
                ExportStreamEntry {
                    source_path: bundle_dir.join(relative),
                    kind,
                },
            );
            continue;
        }
        if relative.starts_with("screenshots/") || relative.starts_with("video/") {
            if !options.include_visual || !kept_artifact_paths.contains(relative) {
                continue;
            }
            let kind = if is_text_path(relative) {
                ExportStreamKind::Text
            } else {
                ExportStreamKind::RawFile
            };
            stream_entries.insert(
                format!("bundle/{new_relative}"),
                ExportStreamEntry {
                    source_path: bundle_dir.join(relative),
                    kind,
                },
            );
            continue;
        }
        if relative.starts_with("logs/") && !options.include_logs {
            continue;
        }
        let kind = if relative.ends_with(".ndjson") || relative.ends_with(".jsonl") {
            ExportStreamKind::Ndjson { skip_lines: 0 }
        } else if relative.ends_with(".json") {
            ExportStreamKind::Json
        } else if is_text_path(relative) || relative.starts_with("diagnostics/") {
            ExportStreamKind::Text
        } else {
            continue;
        };
        stream_entries.insert(
            format!("bundle/{new_relative}"),
            ExportStreamEntry {
                source_path: bundle_dir.join(relative),
                kind,
            },
        );
    }

    let host_key = extract_host_key(&bundle_dir)?;
    let ctx = ExportStreamContext {
        redactor,
        path_map: &path_map,
        host_key: host_key.as_deref(),
        now_unix: source_timestamp,
        max_pending: options.stream_max_pending_bytes,
    };
    let mut measured: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for (archive_path, entry) in &stream_entries {
        let values = measure_export_stream(&ctx, entry, archive_path, &mut counts)?;
        measured.insert(archive_path.clone(), values);
    }

    let manifest_rel = format!(
        "bundle/{}",
        path_map
            .get("artifacts/manifest.json")
            .cloned()
            .ok_or_else(|| integrity_error("missing path mapping for artifacts/manifest.json"))?
    );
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
        let measured_key = format!("bundle/{new_path}");
        let Some((bytes, sha256)) = measured.get(&measured_key) else {
            return Err(integrity_error(format!(
                "kept artifact '{}' was not exported",
                artifact.path
            )));
        };
        let mut updated = artifact.clone();
        updated.path = new_path;
        updated.bytes = *bytes;
        updated.sha256 = sha256.clone();
        updated_artifacts.push(updated);
    }
    let final_manifest = ArtifactManifest::new(&original_run_id, updated_artifacts);
    let mut manifest_value = serde_json::to_value(&final_manifest)
        .map_err(|error| schema_error(format!("serialize filtered artifacts: {error}")))?;
    scrub_host_key_value(&mut manifest_value, host_key.as_deref(), &mut counts);
    let (manifest_bytes, local) =
        redact_json_value_bytes(redactor, &manifest_value, source_timestamp)?;
    merge_counts(&mut counts, local);

    let mut planned_entries: Vec<PlannedEntry> = Vec::new();
    for (archive_path, entry) in stream_entries {
        let Some((size, sha256)) = measured.get(&archive_path) else {
            return Err(integrity_error(format!(
                "missing measurement for exported entry '{archive_path}'"
            )));
        };
        planned_entries.push(PlannedEntry {
            archive_path,
            size: *size,
            sha256: sha256.clone(),
            source: PlannedSource::Stream(entry),
        });
    }
    planned_entries.push(PlannedEntry {
        archive_path: manifest_rel,
        size: manifest_bytes.len() as u64,
        sha256: evidence_v2::sha256_hex(&manifest_bytes),
        source: PlannedSource::Generated(manifest_bytes),
    });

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
            "events_included": events_included,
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
    let mut manifest_entries: Vec<Value> = planned_entries
        .iter()
        .map(|entry| {
            json!({
                "path": entry.archive_path,
                "bytes": entry.size,
                "sha256": entry.sha256,
            })
        })
        .collect();
    for (path, bytes) in [
        ("export.json", &export_text),
        ("redaction.json", &redaction_text),
    ] {
        let size = bytes.len() as u64;
        let sha256 = evidence_v2::sha256_hex(bytes);
        manifest_entries.push(json!({
            "path": path,
            "bytes": size,
            "sha256": sha256,
        }));
        planned_entries.push(PlannedEntry {
            archive_path: path.to_owned(),
            size,
            sha256,
            source: PlannedSource::Generated(bytes.clone()),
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
    planned_entries.push(PlannedEntry {
        archive_path: String::from("EXPORT-MANIFEST.json"),
        size: manifest_bytes.len() as u64,
        sha256: evidence_v2::sha256_hex(&manifest_bytes),
        source: PlannedSource::Generated(manifest_bytes),
    });
    planned_entries.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    Ok(ExportPlan {
        entries: planned_entries,
        export_json,
        path_map,
        host_key,
        now_unix: source_timestamp,
        max_pending: options.stream_max_pending_bytes,
    })
}

struct CountingWriter<W: Write> {
    inner: W,
    bytes: u64,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.bytes = self.bytes.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn write_export_plan<W: Write>(
    writer: W,
    plan: &ExportPlan,
    redactor: &Redactor,
) -> Result<(), StageError> {
    let ctx = ExportStreamContext {
        redactor,
        path_map: &plan.path_map,
        host_key: plan.host_key.as_deref(),
        now_unix: plan.now_unix,
        max_pending: plan.max_pending,
    };
    let extra_literals: Vec<(LeakClass, &str)> = match plan.host_key.as_deref() {
        Some(hk) if !hk.is_empty() => vec![(LeakClass::HostKey, hk)],
        _ => Vec::new(),
    };
    let mut scanner = LeakScanner::new(redactor, &extra_literals);
    let mut seen = BTreeSet::new();
    for entry in &plan.entries {
        if !seen.insert(entry.archive_path.as_str()) {
            return Err(config_error(format!(
                "duplicate archive path '{}'",
                entry.archive_path
            )));
        }
    }
    // Second independent leak gate (§5.3): scan every tar member name before writing any entry
    // so member-name leaks are always reported as `entry: "<member-name>"` rather than shadowed
    // by manifest entries listing the same path.
    for entry in &plan.entries {
        scanner.reset();
        if let Some(class) = scanner
            .push(entry.archive_path.as_bytes())
            .or_else(|| scanner.finish())
        {
            return Err(leak_gate_error(class, "<member-name>"));
        }
    }
    let mut encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(writer, flate2::Compression::default());
    for entry in &plan.entries {
        let header = tar_header(&entry.archive_path, entry.size)?;
        encoder
            .write_all(&header)
            .map_err(|error| archive_io_error("write archive header", error))?;
        scanner.reset();
        match &entry.source {
            PlannedSource::Stream(stream) => {
                let mut gate = LeakGateWriter {
                    inner: &mut encoder,
                    scanner: &mut scanner,
                    hit: None,
                };
                let result = write_export_stream(
                    &ctx,
                    stream,
                    &entry.archive_path,
                    entry.size,
                    &entry.sha256,
                    &mut gate,
                );
                if let Some(class) = gate.hit {
                    return Err(leak_gate_error(class, &entry.archive_path));
                }
                result?;
                if let Some(class) = scanner.finish() {
                    return Err(leak_gate_error(class, &entry.archive_path));
                }
            }
            PlannedSource::Generated(bytes) => {
                if bytes.len() as u64 != entry.size {
                    return Err(integrity_error(format!(
                        "generated archive entry '{}' size mismatch",
                        entry.archive_path
                    )));
                }
                let mut gate = LeakGateWriter {
                    inner: &mut encoder,
                    scanner: &mut scanner,
                    hit: None,
                };
                let result = gate.write_all(bytes);
                if let Some(class) = gate.hit {
                    return Err(leak_gate_error(class, &entry.archive_path));
                }
                result.map_err(|error| archive_io_error("write generated archive entry", error))?;
                if let Some(class) = scanner.finish() {
                    return Err(leak_gate_error(class, &entry.archive_path));
                }
            }
        }
        let pad = ((512 - (entry.size % 512)) % 512) as usize;
        if pad > 0 {
            encoder
                .write_all(&[0u8; 512][..pad])
                .map_err(|error| archive_io_error("write archive padding", error))?;
        }
    }
    encoder
        .write_all(&[0u8; 1024])
        .map_err(|error| archive_io_error("write archive trailer", error))?;
    encoder
        .finish()
        .map_err(|error| archive_io_error("finish gzip archive", error))?;
    Ok(())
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

/// Write a deterministic redacted export archive through a bounded streaming writer.
pub fn write_export_file_counted(
    evidence_root: &Path,
    run_id: &str,
    out: &Path,
    options: &ExportOptions,
    redactor: &Redactor,
    now_unix: u64,
) -> Result<(Value, u64), StageError> {
    let prepared = prepare_export(evidence_root, run_id, options, redactor, now_unix)?;
    let bytes = prepared.write_to(out, redactor)?;
    Ok((prepared.plan.export_json, bytes))
}

/// An export whose redacted content length and sha256 were measured in a first pass; the
/// write pass fails if any source changed in between.
pub struct PreparedExport {
    plan: ExportPlan,
}

pub fn prepare_export(
    evidence_root: &Path,
    run_id: &str,
    options: &ExportOptions,
    redactor: &Redactor,
    now_unix: u64,
) -> Result<PreparedExport, StageError> {
    Ok(PreparedExport {
        plan: build_export_plan(evidence_root, run_id, options, redactor, now_unix)?,
    })
}

impl PreparedExport {
    pub fn export_json(&self) -> &Value {
        &self.plan.export_json
    }

    pub fn write_to(&self, out: &Path, redactor: &Redactor) -> Result<u64, StageError> {
        store::write_atomic_user_stream(out, |file| write_export_plan(file, &self.plan, redactor))
    }
}

/// Report the deterministic archive byte length without materializing the archive.
pub fn export_archive_stream_count(
    evidence_root: &Path,
    run_id: &str,
    options: &ExportOptions,
    redactor: &Redactor,
    now_unix: u64,
) -> Result<(Value, u64), StageError> {
    let plan = build_export_plan(evidence_root, run_id, options, redactor, now_unix)?;
    let mut counting = CountingWriter {
        inner: std::io::sink(),
        bytes: 0,
    };
    write_export_plan(&mut counting, &plan, redactor)?;
    Ok((plan.export_json, counting.bytes))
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
    write_export_file_counted(evidence_root, run_id, out, options, redactor, now_unix)
        .map(|(value, _bytes)| value)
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

const IMPORT_METADATA_MAX_BYTES: u64 = 4 * 1024 * 1024;
const IMPORT_REQUIRED_BUNDLE_FILES: [&str; 8] = [
    "run.json",
    "verdict.json",
    "provenance.json",
    "fingerprint.json",
    "cleanup.json",
    "capture.json",
    "artifacts/manifest.json",
    "events.ndjson",
];

struct ImportManifestFile {
    bytes: u64,
    sha256: String,
}

struct ImportHeader {
    manifest_files: BTreeMap<String, ImportManifestFile>,
    export_id: String,
    original_run_id: String,
    mode: stage_core::mode::ModeId,
}

fn open_import_archive(path: &Path) -> Result<fs::File, StageError> {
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
    fs::File::open(path).map_err(|error| {
        archive_error(
            ErrorCode::ConfigBundleMissing,
            format!("open archive {}: {error}", path.display()),
        )
    })
}

fn scan_import_header(archive_path: &Path) -> Result<ImportHeader, StageError> {
    let file = open_import_archive(archive_path)?;
    let mut decoder = flate2::read::GzDecoder::new(BufReader::new(file));
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut export_bytes: Option<Vec<u8>> = None;
    let mut run_bytes: Option<Vec<u8>> = None;
    {
        let mut stream = TarStream::new(&mut decoder);
        while let Some((path, size)) = stream.next_header()? {
            match path.as_str() {
                "EXPORT-MANIFEST.json" => {
                    manifest_bytes =
                        Some(stream.read_entry_vec(&path, size, IMPORT_METADATA_MAX_BYTES)?);
                }
                "export.json" => {
                    export_bytes =
                        Some(stream.read_entry_vec(&path, size, IMPORT_METADATA_MAX_BYTES)?);
                }
                "bundle/run.json" => {
                    run_bytes =
                        Some(stream.read_entry_vec(&path, size, IMPORT_METADATA_MAX_BYTES)?);
                }
                _ => stream.skip_entry(&path, size)?,
            }
        }
        let mut consumed = stream.consumed;
        drop(stream);
        finish_tar_gz(&mut decoder, &mut consumed)?;
    }
    let manifest_bytes = manifest_bytes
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
    let manifest_files_value = manifest
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| schema_error("import manifest files must be an array"))?;
    let mut manifest_files: BTreeMap<String, ImportManifestFile> = BTreeMap::new();
    for item in manifest_files_value {
        let path = item
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| schema_error("import manifest entry missing path"))?;
        if !safe_relative(path) || path == "EXPORT-MANIFEST.json" {
            return Err(integrity_error(format!(
                "import manifest lists invalid path '{path}'"
            )));
        }
        if manifest_files.contains_key(path) {
            return Err(integrity_error(format!(
                "import manifest lists duplicate path '{path}'"
            )));
        }
        let expected_bytes = item
            .get("bytes")
            .and_then(Value::as_u64)
            .ok_or_else(|| schema_error(format!("import manifest entry '{path}' missing bytes")))?;
        let expected_sha = item.get("sha256").and_then(Value::as_str).ok_or_else(|| {
            schema_error(format!("import manifest entry '{path}' missing sha256"))
        })?;
        manifest_files.insert(
            path.to_owned(),
            ImportManifestFile {
                bytes: expected_bytes,
                sha256: expected_sha.to_owned(),
            },
        );
    }
    for required in IMPORT_REQUIRED_BUNDLE_FILES {
        if !manifest_files.contains_key(&format!("bundle/{required}")) {
            return Err(schema_error(format!(
                "import bundle is missing required file '{required}'"
            )));
        }
    }
    let export_bytes =
        export_bytes.ok_or_else(|| schema_error("import archive is missing export.json"))?;
    let export_value: Value = serde_json::from_slice(&export_bytes)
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
    let run_bytes =
        run_bytes.ok_or_else(|| integrity_error("import archive missing 'bundle/run.json'"))?;
    let run_value: Value = serde_json::from_slice(&run_bytes)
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
    Ok(ImportHeader {
        manifest_files,
        export_id,
        original_run_id: run.run_id,
        mode: run.mode,
    })
}

fn process_import_json(
    relative: &str,
    bytes: &[u8],
    run_ids: (&str, &str),
    manifest_files: &BTreeMap<String, ImportManifestFile>,
    redactor: &Redactor,
    now_unix: u64,
    counts: &mut BTreeMap<String, u64>,
) -> Result<Vec<u8>, StageError> {
    let (original_run_id, new_run_id) = run_ids;
    let mut value: Value = serde_json::from_slice(bytes)
        .map_err(|error| schema_error(format!("import {relative} json: {error}")))?;
    rewrite_run_id(&mut value, original_run_id, new_run_id);
    if relative == "run.json" && !manifest_files.contains_key("bundle/measurements.json") {
        if let Some(files) = value.get_mut("files").and_then(Value::as_object_mut) {
            files.remove("measurements");
        }
    }
    let (scrubbed, local) = redactor.scrub_with_report(&value, now_unix);
    merge_counts(counts, local.counts_by_rule);
    if relative == "run.json" {
        if scrubbed.get("schema_version").and_then(Value::as_u64)
            != Some(EVIDENCE_SCHEMA_VERSION as u64)
            || scrubbed.get("kind").and_then(Value::as_str) != Some("run")
        {
            return Err(schema_error(
                "import bundle run.json has unsupported schema_version or kind",
            ));
        }
        let run: RunRecord = serde_json::from_value(scrubbed.clone())
            .map_err(|error| schema_error(format!("import run.json shape: {error}")))?;
        if run.run_id != new_run_id {
            return Err(schema_error("import run.json run_id rewrite failed"));
        }
    }
    if relative == "measurements.json" {
        let doc: stage_core::evidence_v2::MeasurementsDocument =
            serde_json::from_value(scrubbed.clone())
                .map_err(|error| schema_error(format!("import measurements.json: {error}")))?;
        doc.validate(new_run_id)?;
    }
    let mut text = serde_json::to_string_pretty(&scrubbed)
        .map_err(|error| schema_error(format!("serialize import {relative}: {error}")))?;
    text.push('\n');
    Ok(text.into_bytes())
}

struct ImportNdjsonStream<'a> {
    redactor: &'a Redactor,
    now_unix: u64,
    run_ids: Option<(&'a str, &'a str)>,
    pending: Vec<u8>,
}

impl ImportNdjsonStream<'_> {
    fn process_line<W: Write>(
        &self,
        line: &[u8],
        counts: &mut BTreeMap<String, u64>,
        writer: &mut W,
    ) -> Result<(), StageError> {
        let trimmed = line
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
            .map(|start| {
                let end = line
                    .iter()
                    .rposition(|byte| !byte.is_ascii_whitespace())
                    .map(|index| index + 1)
                    .unwrap_or(start);
                &line[start..end]
            });
        let Some(trimmed) = trimmed else {
            return Ok(());
        };
        let text = std::str::from_utf8(trimmed)
            .map_err(|error| schema_error(format!("import ndjson line is not UTF-8: {error}")))?;
        let mut value: Value = serde_json::from_str(text)
            .map_err(|error| schema_error(format!("import ndjson line: {error}")))?;
        if let Some((old, new)) = self.run_ids {
            rewrite_run_id(&mut value, old, new);
        }
        let (scrubbed, local) = self.redactor.scrub_with_report(&value, self.now_unix);
        merge_counts(counts, local.counts_by_rule);
        let mut out = serde_json::to_string(&scrubbed)
            .map_err(|error| schema_error(format!("serialize import ndjson line: {error}")))?;
        out.push('\n');
        writer
            .write_all(out.as_bytes())
            .map_err(|error| archive_io_error("write import ndjson line", error))
    }

    fn push_bytes<W: Write>(
        &mut self,
        chunk: &[u8],
        counts: &mut BTreeMap<String, u64>,
        writer: &mut W,
    ) -> Result<(), StageError> {
        let mut start = 0usize;
        for (index, byte) in chunk.iter().enumerate() {
            if *byte == b'\n' {
                self.pending.extend_from_slice(&chunk[start..=index]);
                if self.pending.len() > NDJSON_MAX_LINE_BYTES {
                    return Err(integrity_error(format!(
                        "import ndjson line exceeds the validated size limit of {NDJSON_MAX_LINE_BYTES} bytes"
                    )));
                }
                let line = std::mem::take(&mut self.pending);
                let result = self.process_line(&line, counts, writer);
                self.pending = line;
                self.pending.clear();
                result?;
                start = index + 1;
            }
        }
        if start < chunk.len() {
            self.pending.extend_from_slice(&chunk[start..]);
            if self.pending.len() > NDJSON_MAX_LINE_BYTES {
                return Err(integrity_error(format!(
                    "import ndjson line exceeds the validated size limit of {NDJSON_MAX_LINE_BYTES} bytes"
                )));
            }
        }
        Ok(())
    }

    fn finish<W: Write>(
        &mut self,
        counts: &mut BTreeMap<String, u64>,
        writer: &mut W,
    ) -> Result<(), StageError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let line = std::mem::take(&mut self.pending);
        self.process_line(&line, counts, writer)
    }
}

/// Validate and import a redacted export archive into a new local bundle. Never overwrites.
pub fn import_evidence_archive(
    target_root: &Path,
    archive_path: &Path,
    redactor: &Redactor,
    now_unix: u64,
) -> Result<Value, StageError> {
    let header = scan_import_header(archive_path)?;
    let original_run_id = header.original_run_id;
    let (_, archive_hash) = stream_file_sha256(archive_path)?;
    let mut attempt = 0u32;
    let mut new_run_id = parse_import_run_id(now_unix, &archive_hash, attempt);
    while target_root
        .join("runs")
        .join(header.mode.as_str())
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
    let mut staging_guard = StagingCleanupGuard {
        path: &staging_dir,
        armed: true,
    };
    store::ensure_private_dir(&staging_dir)?;

    let file = open_import_archive(archive_path)?;
    let mut decoder = flate2::read::GzDecoder::new(BufReader::new(file));
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut seen_actual: BTreeSet<String> = BTreeSet::new();
    let mut written_bundle: BTreeSet<String> = BTreeSet::new();
    {
        let mut stream = TarStream::new(&mut decoder);
        while let Some((path, size)) = stream.next_header()? {
            if path == "EXPORT-MANIFEST.json" {
                stream.skip_entry(&path, size)?;
                continue;
            }
            let expected = header.manifest_files.get(&path).ok_or_else(|| {
                integrity_error(format!(
                    "import archive contains unmanifested entry '{path}'"
                ))
            })?;
            if expected.bytes != size {
                return Err(integrity_error(format!(
                    "import entry '{path}' size does not match manifest"
                )));
            }
            if let Some(relative) = path.strip_prefix("bundle/") {
                if !safe_relative(relative) {
                    return Err(integrity_error(format!(
                        "import bundle path is invalid: '{relative}'"
                    )));
                }
                if relative == "integrity.json" || relative == "import.json" {
                    let (_, sha) = stream.stream_entry(&path, size, |_| Ok(()))?;
                    if sha != expected.sha256 {
                        return Err(integrity_error(format!(
                            "import entry '{path}' hash does not match manifest"
                        )));
                    }
                    seen_actual.insert(path.clone());
                    continue;
                }
                let is_text = relative.ends_with(".json")
                    || relative == "events.ndjson"
                    || is_text_path(relative);
                let destination = staging_dir.join(relative);
                if is_text {
                    if relative.ends_with(".json") {
                        if size > EXPORT_MAX_JSON_BYTES {
                            return Err(integrity_error(format!(
                                "import JSON entry '{relative}' exceeds the validated size limit of {EXPORT_MAX_JSON_BYTES} bytes"
                            )));
                        }
                        let bytes = stream.read_entry_vec(&path, size, EXPORT_MAX_JSON_BYTES)?;
                        if evidence_v2::sha256_hex(&bytes) != expected.sha256 {
                            return Err(integrity_error(format!(
                                "import entry '{path}' hash does not match manifest"
                            )));
                        }
                        let rewritten = process_import_json(
                            relative,
                            &bytes,
                            (&original_run_id, &new_run_id),
                            &header.manifest_files,
                            redactor,
                            now_unix,
                            &mut counts,
                        )?;
                        store::write_atomic_private(&destination, &rewritten, 0o600)?;
                    } else if relative == "events.ndjson"
                        || relative.ends_with(".ndjson")
                        || relative.ends_with(".jsonl")
                    {
                        store::write_atomic_private_stream(&destination, 0o600, |out| {
                            let mut processor = ImportNdjsonStream {
                                redactor,
                                now_unix,
                                run_ids: if relative == "events.ndjson" {
                                    Some((&original_run_id, &new_run_id))
                                } else {
                                    None
                                },
                                pending: Vec::new(),
                            };
                            let (_, sha) = stream.stream_entry(&path, size, |chunk| {
                                processor.push_bytes(chunk, &mut counts, out)
                            })?;
                            if sha != expected.sha256 {
                                return Err(integrity_error(format!(
                                    "import entry '{path}' hash does not match manifest"
                                )));
                            }
                            processor.finish(&mut counts, out)?;
                            Ok(())
                        })?;
                    } else {
                        store::write_atomic_private_stream(&destination, 0o600, |out| {
                            let mut state = StreamTextRedactor::new(
                                redactor,
                                None,
                                STREAM_MAX_PENDING_BYTES_DEFAULT,
                            );
                            let (_, sha) = stream.stream_entry(&path, size, |chunk| {
                                state.push_bytes(chunk, &mut counts, out)
                            })?;
                            if sha != expected.sha256 {
                                return Err(integrity_error(format!(
                                    "import entry '{path}' hash does not match manifest"
                                )));
                            }
                            state.finish(&mut counts, out)?;
                            Ok(())
                        })?;
                    }
                    written_bundle.insert(relative.to_owned());
                } else {
                    store::write_atomic_private_stream(&destination, 0o600, |out| {
                        let (_, sha) = stream.stream_entry(&path, size, |chunk| {
                            out.write_all(chunk)
                                .map_err(|error| archive_io_error("write import entry", error))
                        })?;
                        if sha != expected.sha256 {
                            return Err(integrity_error(format!(
                                "import entry '{path}' hash does not match manifest"
                            )));
                        }
                        Ok(())
                    })?;
                    written_bundle.insert(relative.to_owned());
                }
                seen_actual.insert(path.clone());
            } else {
                let (_, sha) = stream.stream_entry(&path, size, |_| Ok(()))?;
                if sha != expected.sha256 {
                    return Err(integrity_error(format!(
                        "import entry '{path}' hash does not match manifest"
                    )));
                }
                seen_actual.insert(path.clone());
            }
        }
        let mut consumed = stream.consumed;
        drop(stream);
        finish_tar_gz(&mut decoder, &mut consumed)?;
    }
    for path in header.manifest_files.keys() {
        if !seen_actual.contains(path) {
            return Err(integrity_error(format!("import archive missing '{path}'")));
        }
    }
    for required in IMPORT_REQUIRED_BUNDLE_FILES {
        if !written_bundle.contains(required) {
            return Err(schema_error(format!(
                "import bundle is missing required file '{required}'"
            )));
        }
    }
    let import_record = ImportRecord {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        kind: String::from("import"),
        run_id: new_run_id.clone(),
        export_id: header.export_id.clone(),
        original_run_id: original_run_id.clone(),
        provenance: String::from("imported"),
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
    let published = publish_staging_bundle(target_root, &staging_dir, &new_run_id, header.mode)?;
    staging_guard.armed = false;
    let verified = match verify_bundle(&published) {
        Ok(verified) => verified,
        Err(error) => {
            return Err(rollback_published_bundle(&published, error));
        }
    };
    Ok(json!({
        "schema_version": EXPORT_SCHEMA_VERSION,
        "run_id": verified.run_id,
        "original_run_id": original_run_id,
        "export_id": header.export_id,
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

/// Remove a bundle that was published but must not stay. A rollback failure is reported in
/// the returned error (message and details), never only logged.
fn rollback_published_bundle(published: &Path, mut cause: StageError) -> StageError {
    if let Err(cleanup_error) = store::remove_dir_all_if_exists(published) {
        cause.message = format!(
            "{}; rollback of published bundle {} also failed: {}",
            cause.message,
            published.display(),
            cleanup_error.message
        );
        cause.details = json!({
            "rollback_failed": true,
            "published_path": published.display().to_string(),
            "rollback_error": cleanup_error.message,
        });
    }
    cause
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

#[derive(Debug, Clone, PartialEq)]
pub enum DiagnosticSource {
    Bytes(Vec<u8>),
    Json(Value),
    Ndjson(Vec<Value>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiagnosticEntry {
    pub path: String,
    pub source: DiagnosticSource,
}

pub type DiagnosticEntries = Vec<DiagnosticEntry>;

impl DiagnosticSource {
    fn write_to<W: Write>(&self, writer: &mut W) -> Result<(), StageError> {
        match self {
            Self::Bytes(bytes) => writer
                .write_all(bytes)
                .map_err(|error| archive_io_error("write diagnostic entry", error)),
            Self::Json(value) => {
                serde_json::to_writer_pretty(&mut *writer, value)
                    .map_err(|error| schema_error(format!("serialize diagnostic json: {error}")))?;
                writer
                    .write_all(b"\n")
                    .map_err(|error| archive_io_error("write diagnostic newline", error))
            }
            Self::Ndjson(values) => {
                for value in values {
                    serde_json::to_writer(&mut *writer, value).map_err(|error| {
                        schema_error(format!("serialize diagnostic ndjson: {error}"))
                    })?;
                    writer
                        .write_all(b"\n")
                        .map_err(|error| archive_io_error("write diagnostic newline", error))?;
                }
                Ok(())
            }
        }
    }
}

fn measure_diagnostic_entry(source: &DiagnosticSource) -> Result<(u64, String), StageError> {
    let mut sink = MeasureWriter::new();
    source.write_to(&mut sink)?;
    Ok(sink.finish())
}

fn write_diagnostic_entries<W: Write>(
    writer: W,
    entries: &DiagnosticEntries,
) -> Result<(), StageError> {
    let mut planned: Vec<(String, u64, String, Option<&DiagnosticSource>)> = Vec::new();
    for entry in entries {
        if !safe_relative(&entry.path) {
            return Err(config_error(format!(
                "invalid diagnostic archive path '{}'",
                entry.path
            )));
        }
        let (size, sha256) = measure_diagnostic_entry(&entry.source)?;
        planned.push((entry.path.clone(), size, sha256, Some(&entry.source)));
    }
    let manifest_entries: Vec<Value> = planned
        .iter()
        .map(|(path, size, sha256, _)| {
            json!({
                "path": path,
                "bytes": size,
                "sha256": sha256,
            })
        })
        .collect();
    let manifest = json!({
        "schema_version": EXPORT_SCHEMA_VERSION,
        "kind": "stage.doctor.manifest",
        "algorithm": "sha256",
        "files": manifest_entries,
    });
    let manifest_text = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest)
            .map_err(|error| schema_error(format!("serialize diagnostic manifest: {error}")))?
    );
    let manifest_bytes = manifest_text.into_bytes();
    let manifest_size = manifest_bytes.len() as u64;
    planned.sort_by(|a, b| a.0.cmp(&b.0));
    let mut seen = BTreeSet::new();
    for (path, _, _, _) in &planned {
        if !seen.insert(path.as_str()) {
            return Err(config_error(format!(
                "duplicate diagnostic archive path '{path}'"
            )));
        }
    }
    if !seen.insert("manifest.json") {
        return Err(config_error(
            "diagnostic entries may not contain manifest.json",
        ));
    }
    let all_paths: Vec<String> = {
        let mut paths: Vec<String> = planned.iter().map(|(p, _, _, _)| p.clone()).collect();
        paths.push(String::from("manifest.json"));
        paths.sort();
        paths
    };
    let mut encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(writer, flate2::Compression::default());
    for path in all_paths {
        if path == "manifest.json" {
            let header = tar_header(&path, manifest_size)?;
            encoder
                .write_all(&header)
                .map_err(|error| archive_io_error("write diagnostic header", error))?;
            encoder
                .write_all(&manifest_bytes)
                .map_err(|error| archive_io_error("write diagnostic manifest", error))?;
            let pad = ((512 - (manifest_size % 512)) % 512) as usize;
            if pad > 0 {
                encoder
                    .write_all(&[0u8; 512][..pad])
                    .map_err(|error| archive_io_error("write diagnostic padding", error))?;
            }
            continue;
        }
        let Some((_, size, _, source)) = planned
            .iter()
            .find(|(entry_path, _, _, _)| *entry_path == path)
        else {
            return Err(integrity_error(format!(
                "missing diagnostic entry for manifest path '{path}'"
            )));
        };
        let header = tar_header(&path, *size)?;
        encoder
            .write_all(&header)
            .map_err(|error| archive_io_error("write diagnostic header", error))?;
        let mut counted = CountedWriter {
            inner: &mut encoder,
            written: 0,
            hasher: Sha256::new(),
        };
        if let Some(source) = source {
            source.write_to(&mut counted)?;
        }
        if counted.written != *size {
            return Err(integrity_error(format!(
                "diagnostic entry '{path}' changed while writing"
            )));
        }
        let pad = ((512 - (*size % 512)) % 512) as usize;
        if pad > 0 {
            encoder
                .write_all(&[0u8; 512][..pad])
                .map_err(|error| archive_io_error("write diagnostic padding", error))?;
        }
    }
    encoder
        .write_all(&[0u8; 1024])
        .map_err(|error| archive_io_error("write diagnostic trailer", error))?;
    encoder
        .finish()
        .map_err(|error| archive_io_error("finish diagnostic gzip", error))?;
    Ok(())
}

/// Deterministic archive helper for doctor diagnostic bundles.
pub fn write_diagnostic_archive(
    out_path: &Path,
    entries: DiagnosticEntries,
) -> Result<u64, StageError> {
    store::write_atomic_user_stream(out_path, |file| write_diagnostic_entries(file, &entries))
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
    let files = collect_bundle_paths(staging_dir)?;
    for relative in &files {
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
    for file in &files {
        if file == "integrity.json" {
            continue;
        }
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
    // From here the staging guard no longer owns the tree: the final path does.
    if let Err(error) = store::set_tree_read_only(&destination) {
        return Err(rollback_published_bundle(&destination, error));
    }
    Ok(destination)
}

#[cfg(test)]
mod stream_redaction_tests {
    use super::*;

    const SECRET: &str = "correct horse battery staple";

    fn redactor() -> Redactor {
        crate::config::neutral_redactor()
            .expect("redactor")
            .with_accounts(
                vec![String::from("/tmp/local-home")],
                vec![String::from("local-user")],
            )
            .with_known_secrets(&[String::from(SECRET)])
    }

    fn stream(text: &str, redactor: &Redactor, max_pending: usize) -> Result<String, StageError> {
        let mut out = Vec::new();
        let mut counts = BTreeMap::new();
        stream_text_redacted(
            &mut text.as_bytes(),
            &mut out,
            redactor,
            None,
            max_pending,
            &mut counts,
        )?;
        Ok(String::from_utf8(out).unwrap())
    }

    /// Multi-line secrets: (text, value that must never appear in any output).
    const LEAK_CASES: &[(&str, &str)] = &[
        ("Password:\nhunter2\n", "hunter2"),
        ("api key\nvalue123\n", "value123"),
        ("x-api-key:\n  value123\n", "value123"),
        (
            "Authorization: Bearer\ntok_ABCDEF123456\n",
            "tok_ABCDEF123456",
        ),
        (
            "Authorization:\nBearer tok_ABCDEF123456\n",
            "tok_ABCDEF123456",
        ),
        ("bearer\ntok_ABCDEF123456\n", "tok_ABCDEF123456"),
        ("secret = \nhunter2\n", "hunter2"),
        ("token \n\n\nhunter2\n", "hunter2"),
        ("token=\"abc\ndef\nghi\" tail\n", "def"),
        ("password: 'one\ntwo\nthree' tail\n", "three"),
        ("secrets:\n  password: hunter2\n", "hunter2"),
        ("# your password\npassword: hunter2\n", "hunter2"),
        ("tokens:\n  github: ghp_ABCDEF123456\n", "ghp_ABCDEF123456"),
        ("password:\n  - hunter2\n", "hunter2"),
        (
            "passwords:\n  - hunter1\n  - hunter2\n  - hunter3\n",
            "hunter3",
        ),
        ("tokens:\n  - ghp_ONE111\n  - ghp_TWO222\n", "ghp_TWO222"),
        (
            "passwords:\n  - hunter1\n  - hunter2\nname: visible\n",
            "hunter2",
        ),
        ("password: # set below\n  hunter2\n", "hunter2"),
        ("password:\n  # set below\n  hunter2\n", "hunter2"),
        ("password:\n  \"abc one\n  def two\" tail\n", "def two"),
        ("passwords:\n  - \"abc one\n  def two\" tail\n", "def two"),
        (
            "passwords:\n  - hunter1\n  - \"abc one\n  def two\" tail\n",
            "def two",
        ),
        ("token=\"abc one\ndef two three\nghi four\" tail\n", "three"),
        ("secret: 'x y\nz w v\nq' tail\n", "w v"),
    ];

    /// Small sizes with the production invariants: a cut can be forced at every byte offset
    /// of a case a few hundred bytes long without megabytes of padding.
    const SWEEP_SIZES: StreamSizes = StreamSizes {
        read_chunk: 256,
        block: 256,
        carry: 128,
    };

    /// Like [`stream`], with explicit sizes.
    fn stream_sized(
        text: &str,
        redactor: &Redactor,
        sizes: StreamSizes,
    ) -> Result<String, StageError> {
        let mut state =
            StreamTextRedactor::new(redactor, None, 16 * sizes.min_pending()).with_sizes(sizes);
        let mut out = Vec::new();
        let mut counts = BTreeMap::new();
        for chunk in text.as_bytes().chunks(sizes.read_chunk) {
            state.push_bytes(chunk, &mut counts, &mut out)?;
        }
        state.finish(&mut counts, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn only_a_private_key_block_suppresses_in_line_cuts() {
        let body = "abc def ghi\n";
        for (marker, cuts_inside) in [
            ("-----BEGIN CERTIFICATE-----\n", true),
            ("-----BEGIN PUBLIC KEY-----\n", true),
            ("-----BEGIN RSA PRIVATE KEY-----\n", false),
        ] {
            let text = format!("{marker}{body}");
            let mut scan = CutScan::default();
            scan.advance(text.as_bytes());
            let def = marker.len() + body.find("def").unwrap();
            assert_eq!(scan.cuts.contains(&def), cuts_inside, "{marker:?}");
        }
    }

    #[test]
    fn production_stream_sizes_keep_the_cut_invariants() {
        let sizes = StreamSizes::PRODUCTION;
        assert!(sizes.first_cut_is_block_plus_carry());
        assert!(STREAM_MAX_PENDING_BYTES_DEFAULT >= sizes.min_pending());
        assert!(SWEEP_SIZES.first_cut_is_block_plus_carry());
    }

    /// `case` placed so the first cut candidate lands `offset` bytes into it: input arrives in
    /// read chunks, and the first cut happens when two chunks are pending (`block + carry` is
    /// the candidate: pending minus the carry window).
    fn text_with_candidate_at(case: &str, offset: usize, sizes: StreamSizes) -> String {
        assert!(sizes.first_cut_is_block_plus_carry());
        assert!(case.len() <= sizes.block + sizes.carry, "case too long");
        let mut before = sizes.block + sizes.carry - offset;
        let mut text = String::new();
        if before % 2 == 1 {
            text.push_str("aa\n");
            before -= 3;
        }
        text.push_str(&"a\n".repeat(before / 2));
        text.push_str(case);
        let target = 2 * sizes.read_chunk + case.len();
        let mut rest = target.saturating_sub(text.len());
        if rest % 2 == 1 {
            text.push_str("bb\n");
            rest = rest.saturating_sub(3);
        }
        text.push_str(&"b\n".repeat(rest / 2));
        text
    }

    mod corpus {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../stage-core/tests/redaction_corpus.rs"
        ));
    }

    /// Every corpus case, with a stream cut candidate at every byte offset of the case: the
    /// streamed output equals whole-text redaction, no LEAK needle survives and every KEEP
    /// needle does.
    #[test]
    fn redaction_corpus_matrix_covers_every_case_at_every_stream_cut_offset() {
        let redactor = corpus::corpus_redactor().expect("corpus redactor");
        let cases: Vec<(&str, &str, &[&str], bool)> = corpus::LEAK_CASES
            .iter()
            .map(|(name, input, needles)| (*name, *input, *needles, true))
            .chain(
                corpus::KEEP_CASES
                    .iter()
                    .map(|(name, input, needles)| (*name, *input, *needles, false)),
            )
            .collect();
        let workers = 2;
        let mut failures: Vec<String> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|worker| {
                    let (cases, redactor) = (&cases, &redactor);
                    scope.spawn(move || {
                        let mut failures = Vec::new();
                        for (name, input, needles, leak) in
                            cases.iter().skip(worker).step_by(workers)
                        {
                            for offset in 0..=input.len() {
                                if !input.is_char_boundary(offset) {
                                    continue;
                                }
                                let text = text_with_candidate_at(input, offset, SWEEP_SIZES);
                                let streamed =
                                    stream_sized(&text, redactor, SWEEP_SIZES).expect("stream");
                                if streamed != redactor.scrub_str(&text) {
                                    failures.push(format!("{name}@{offset}: streamed != whole"));
                                }
                                for needle in needles.iter() {
                                    if streamed.contains(needle) == *leak {
                                        failures.push(format!("{name}@{offset}: {needle:?}"));
                                    }
                                }
                            }
                        }
                        failures
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().expect("sweep worker"))
                .collect()
        });
        failures.sort();
        assert!(
            failures.is_empty(),
            "{} failure(s):\n{}",
            failures.len(),
            failures
                .iter()
                .take(40)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    #[test]
    fn streamed_redaction_never_leaks_multi_line_secrets_at_any_cut_offset() {
        let redactor = redactor();
        for (case, secret) in LEAK_CASES {
            for offset in 0..=case.len() {
                let text = text_with_candidate_at(case, offset, SWEEP_SIZES);
                let streamed = stream_sized(&text, &redactor, SWEEP_SIZES).unwrap();
                let whole = redactor.scrub_str(&text);
                assert!(
                    !streamed.contains(secret) && !whole.contains(secret),
                    "{secret:?} leaked for {case:?} at offset {offset}"
                );
                // Compare without dumping the multi-KB filler into the failure message.
                let at = whole.find("token").or_else(|| whole.find("<REDACTED>"));
                assert!(
                    streamed == whole,
                    "streamed differs from whole-text for {case:?} at offset {offset}: \
                     streamed {:?} vs whole {:?}",
                    at.map(|index| streamed.get(index..(index + 80).min(streamed.len()))),
                    at.map(|index| whole.get(index..(index + 80).min(whole.len()))),
                );
            }
        }
    }

    #[test]
    fn single_line_text_streams_with_straddling_secret_and_bounded_pending() {
        let redactor = redactor();
        let word = "lorem ipsum dolor sit amet ";
        let mut text = String::new();
        // A multi-MB single line; the multi-word secret recurs so some occurrence straddles
        // every kind of candidate cut.
        while text.len() < 3 * 1024 * 1024 {
            text.push_str(word);
            if text.len().is_multiple_of(7) || text.len().is_multiple_of(5) {
                text.push_str(SECRET);
                text.push(' ');
            }
        }
        let streamed = stream(&text, &redactor, STREAM_MAX_PENDING_BYTES_DEFAULT).unwrap();
        assert_eq!(streamed, redactor.scrub_str(&text));
        assert!(!streamed.contains(SECRET));
    }

    #[test]
    fn apostrophes_in_prose_do_not_disable_cuts_on_a_multi_mb_line() {
        let redactor = redactor();
        // One apostrophe up front: a scan that toggles quote state on it never offers a cut
        // again, so the pending text grows to the size limit.
        let mut text = String::from("don't ");
        while text.len() < 3 * 1024 * 1024 {
            text.push_str("lorem ipsum dolor sit amet ");
        }
        let streamed = stream(&text, &redactor, STREAM_MAX_PENDING_BYTES_DEFAULT)
            .expect("apostrophes are not quoted values");
        assert_eq!(streamed, redactor.scrub_str(&text));
    }

    #[test]
    fn needle_straddle_check_uses_byte_offsets_not_a_lossy_window() {
        // The window start lands inside a multi-byte char; a lossy string would shift every
        // offset by the replacement character's width and report a phantom straddle.
        let long = "long secret with spaces";
        let short = "aa bb cc";
        let redactor = crate::config::neutral_redactor()
            .expect("redactor")
            .with_known_secrets(&[long.to_owned(), short.to_owned()]);
        let mut state = StreamTextRedactor::new(&redactor, None, STREAM_MAX_PENDING_BYTES_DEFAULT);
        let cut = 40;
        let mut pending = vec![b'x'; cut - long.len() - 1];
        pending.extend_from_slice("\u{e9}".as_bytes());
        pending.resize(cut - short.len(), b'x');
        pending.extend_from_slice(short.as_bytes());
        pending.resize(cut + 20, b'x');
        assert_eq!(pending.len(), cut + 20);
        state.pending = pending;
        assert!(
            !state.needle_straddles(cut),
            "needle ends exactly at the cut and does not straddle it"
        );
        // And a needle that really covers the cut is still found.
        let mut covering = state.pending.clone();
        covering[cut - 3..cut + 5].copy_from_slice(short.as_bytes());
        state.pending = covering;
        assert!(state.needle_straddles(cut));
    }

    #[test]
    fn no_safe_cut_is_a_bounded_size_limit_error() {
        let redactor = redactor();
        let mut text = String::from("token=");
        text.push_str(&"x".repeat(3 * 1024 * 1024));
        let error = stream(&text, &redactor, 256 * 1024).unwrap_err();
        assert!(
            error.message.contains("validated size limit"),
            "{}",
            error.message
        );
    }

    #[test]
    fn leak_gate_writer_survives_short_writes_without_corrupting_carry() {
        struct ShortWriter {
            limit: usize,
            out: Vec<u8>,
        }
        impl Write for ShortWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let n = buf.len().min(self.limit);
                self.out.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let redactor = redactor();
        // Word needle ending at chunk boundary followed by space: short writes must not re-push
        // the tail and corrupt the carry into "local-userlocal-user ".
        let mut inner = ShortWriter {
            limit: 5,
            out: Vec::new(),
        };
        let mut scanner = LeakScanner::new(&redactor, &[]);
        {
            let mut gate = LeakGateWriter {
                inner: &mut inner,
                scanner: &mut scanner,
                hit: None,
            };
            gate.write_all(b"header local-user").unwrap();
            let err = gate.write_all(b" tail");
            assert!(err.is_err(), "short-write stream must still detect leak");
            assert_eq!(gate.hit, Some(LeakClass::Account));
        }
        // Word needle ending at chunk boundary followed by 's': must NOT false-positive.
        let mut inner = ShortWriter {
            limit: 5,
            out: Vec::new(),
        };
        let mut scanner = LeakScanner::new(&redactor, &[]);
        {
            let mut gate = LeakGateWriter {
                inner: &mut inner,
                scanner: &mut scanner,
                hit: None,
            };
            gate.write_all(b"header local-user").unwrap();
            gate.write_all(b"s tail").unwrap();
            assert_eq!(gate.hit, None);
        }
        assert_eq!(scanner.finish(), None);
        assert_eq!(inner.out, b"header local-users tail");
    }
}
