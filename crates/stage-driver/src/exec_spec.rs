//! `exec-spec` trampoline: validate an engine-written spec, then `execve` (contract §5.1).

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use stage_core::error::StageError;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecSpec {
    pub schema_version: u32,
    pub path: String,
    /// Each argv entry hex-encoded, so arbitrary bytes survive JSON.
    pub argv_hex: Vec<String>,
    pub cwd: String,
    pub workspace: String,
    pub env: BTreeMap<String, String>,
    pub pid_file: String,
}

/// Validate the spec at `spec_path` and replace this process with the test. Only returns on error.
pub fn run(_spec_path: &Path) -> StageError {
    crate::not_implemented("exec-spec")
}
