//! Append-only NDJSON journal of agent events (never token material).

use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::Value;
use stage_core::error::StageError;

pub struct Journal {
    path: PathBuf,
    seq: Mutex<u64>,
}

impl Journal {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            seq: Mutex::new(0),
        }
    }

    pub fn record(&self, event: &str, data: Value) -> Result<(), StageError> {
        let _ = (&self.path, &self.seq, event, data);
        Err(crate::not_implemented("journal"))
    }
}
