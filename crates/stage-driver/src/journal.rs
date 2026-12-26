//! Append-only NDJSON journal of agent events (never token material).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde_json::{json, Value};
use stage_core::error::{ErrorCode, Phase, StageError};
use stage_platform::store::append_bytes_private;

const JOURNAL_FILE_MODE: u32 = 0o600;

pub struct Journal {
    path: PathBuf,
    seq: Mutex<u64>,
    failed: AtomicBool,
}

impl Journal {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            seq: Mutex::new(0),
            failed: AtomicBool::new(false),
        }
    }

    /// True once any write failed: the record of what the agent did is incomplete, so the
    /// session is tainted and refuses further work.
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    /// A journal that cannot be written is an invariant violation, never a silent drop.
    pub fn record(&self, event: &str, data: Value) -> Result<(), StageError> {
        let mut seq = self.seq.lock().map_err(|_| {
            StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::Execute,
                "driver journal lock poisoned",
            )
        })?;
        *seq += 1;
        let mut line = serde_json::to_vec(&json!({"seq": *seq, "event": event, "data": data}))
            .map_err(|error| {
                StageError::new(
                    ErrorCode::HarnessInvariantViolation,
                    Phase::Execute,
                    format!("encode journal entry: {error}"),
                )
            })?;
        line.push(b'\n');
        append_bytes_private(&self.path, &line, JOURNAL_FILE_MODE).map_err(|error| {
            self.failed.store(true, Ordering::SeqCst);
            StageError::new(
                ErrorCode::HarnessInvariantViolation,
                Phase::Execute,
                format!("driver journal write failed: {}", error.message),
            )
        })
    }
}
