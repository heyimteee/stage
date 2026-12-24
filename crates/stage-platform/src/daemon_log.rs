//! Structured, rotated, redacted NDJSON daemon logs at `<state_root>/logs/daemon.ndjson`.

use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::format_timestamp;
use stage_core::redact::Redactor;

use crate::store;

pub const DEFAULT_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const DEFAULT_LOG_MAX_FILES: usize = 5;

fn log_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Report, message.into())
}

#[derive(Clone)]
pub struct DaemonLog {
    root: PathBuf,
    max_bytes: u64,
    max_files: usize,
    redactor: Redactor,
}

impl DaemonLog {
    pub fn new(state_root: &Path, max_bytes: u64, max_files: usize, redactor: Redactor) -> Self {
        Self {
            root: state_root.join("logs"),
            max_bytes: max_bytes.max(1024),
            max_files: max_files.max(1),
            redactor,
        }
    }

    pub fn path(&self) -> PathBuf {
        self.root.join("daemon.ndjson")
    }

    pub fn archive_glob_prefix(&self) -> &'static str {
        "daemon."
    }

    fn archives(&self) -> Result<Vec<PathBuf>, StageError> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(log_error(format!(
                    "read daemon log directory {}: {error}",
                    self.root.display()
                )))
            }
        };
        let mut files: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                log_error(format!(
                    "read daemon log directory {}: {error}",
                    self.root.display()
                ))
            })?;
            let path = entry.path();
            if path == self.path() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !(name.starts_with("daemon.") && name.ends_with(".ndjson")) {
                continue;
            }
            let meta = fs::symlink_metadata(&path).map_err(|error| {
                log_error(format!("stat daemon log {}: {error}", path.display()))
            })?;
            if meta.file_type().is_symlink() {
                return Err(log_error(format!(
                    "daemon log archive {} is a symlink",
                    path.display()
                )));
            }
            if meta.is_file() {
                files.push(path);
            }
        }
        files.sort();
        Ok(files)
    }

    fn next_archive_sequence(&self, archives: &[PathBuf]) -> u32 {
        archives
            .iter()
            .filter_map(|path| {
                let name = path.file_name()?.to_string_lossy();
                let rest = name.strip_prefix("daemon.")?.strip_suffix(".ndjson")?;
                let (_, sequence) = rest.rsplit_once('-')?;
                sequence.parse::<u32>().ok()
            })
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "daemon log record mirrors the event field set"
    )]
    pub fn record(
        &self,
        now_unix: u64,
        level: &str,
        component: &str,
        event: &str,
        run_id: Option<&str>,
        correlation_id: Option<&str>,
        code: Option<&str>,
        message: &str,
    ) -> Result<(), StageError> {
        let value = json!({
            "schema_version": 1,
            "timestamp": format_timestamp(now_unix),
            "ts_unix": now_unix,
            "level": self.redactor.scrub_str(level),
            "component": self.redactor.scrub_str(component),
            "event": self.redactor.scrub_str(event),
            "run_id": run_id.map(|value| self.redactor.scrub_str(value)),
            "correlation_id": correlation_id.map(|value| self.redactor.scrub_str(value)),
            "code": code,
            "message": self.redactor.scrub_str(message),
        });
        let mut line = serde_json::to_string(&value)
            .map_err(|error| log_error(format!("serialize daemon log: {error}")))?;
        line.push('\n');
        let active = self.path();
        let current_size = match fs::metadata(&active) {
            Ok(meta) => meta.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => {
                return Err(log_error(format!(
                    "stat daemon log {}: {error}",
                    active.display()
                )))
            }
        };
        if current_size > 0 && current_size.saturating_add(line.len() as u64) > self.max_bytes {
            self.rotate(now_unix)?;
        }
        store::ensure_private_dir(&self.root)?;
        store::append_bytes_private(&active, line.as_bytes(), 0o600)?;
        store::sync_file(&active)?;
        Ok(())
    }

    fn rotate(&self, now_unix: u64) -> Result<(), StageError> {
        let active = self.path();
        let active_meta = match fs::symlink_metadata(&active) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(log_error(format!(
                    "stat daemon log {}: {error}",
                    active.display()
                )))
            }
        };
        if !active_meta.is_file() || active_meta.file_type().is_symlink() {
            return Ok(());
        }
        let archives = self.archives()?;
        let mut sequence = self.next_archive_sequence(&archives);
        let target = loop {
            let name = format!("daemon.{now_unix}-{sequence:04}.ndjson");
            let candidate = self.root.join(name);
            match fs::symlink_metadata(&candidate) {
                Ok(_) => {
                    sequence = sequence.checked_add(1).ok_or_else(|| {
                        log_error(format!(
                            "daemon log archive sequence exhausted in {}",
                            self.root.display()
                        ))
                    })?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break candidate,
                Err(error) => {
                    return Err(log_error(format!(
                        "stat daemon log archive {}: {error}",
                        candidate.display()
                    )))
                }
            }
        };
        store::rename_file(&active, &target)?;
        let mut all = self.archives()?;
        all.sort();
        while all.len() > self.max_files {
            let oldest = all.remove(0);
            store::remove_file_if_exists(&oldest)?;
        }
        Ok(())
    }

    /// Read a bounded tail across the active log and newest archives (redacted again at read).
    pub fn tail(&self, max_lines: usize) -> Result<Vec<Value>, StageError> {
        let max_lines = max_lines.clamp(1, 1000);
        let mut paths = self.archives()?;
        paths.push(self.path());
        let mut lines: Vec<String> = Vec::new();
        for path in paths {
            let text = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(log_error(format!(
                        "read daemon log {}: {error}",
                        path.display()
                    )))
                }
            };
            for line in text.lines() {
                if !line.trim().is_empty() {
                    lines.push(line.to_owned());
                }
            }
        }
        let start = lines.len().saturating_sub(max_lines);
        let mut out = Vec::new();
        for line in &lines[start..] {
            if let Ok(value) = serde_json::from_str::<Value>(line) {
                out.push(self.redactor.scrub_value(&value));
            } else {
                out.push(json!({
                    "level": "warn",
                    "component": "daemon",
                    "event": "daemon.log.unparsed",
                    "message": self.redactor.scrub_str(line),
                }));
            }
        }
        Ok(out)
    }
}
