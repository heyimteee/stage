pub mod canonical;
pub mod lock;
pub mod plan;
pub mod schema;
pub mod validate;

use serde_json::Value;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::{ErrorCode, StageError};
use schema::{diagnostics_to_stage_errors, Diagnostic, NormalizedManifest};

pub use lock::{
    build_lockfile, status_from, LockStatus, Lockfile, LOCKFILE_NAME, LOCKFILE_VERSION,
};
pub use plan::{
    build_plan, OverrideSource, Plan, PlanInputs, PlanOptions, PlanOutcome, PlanOverride,
    PLAN_FORMAT_VERSION, PLAN_VERSION,
};
pub use schema::{
    parse_yaml, pre_scan_yaml, NormalizedManifest as Manifest, STAGEFILE_SCHEMA_VERSION,
};
pub use validate::{validate_source, validate_value};

#[derive(Debug, Clone)]
pub struct StagefileError {
    pub errors: Vec<StageError>,
    pub result: Option<Value>,
}

impl StagefileError {
    pub fn from_diagnostics(diagnostics: Vec<Diagnostic>) -> Self {
        let mut sorted = diagnostics;
        sorted.sort_by(|a, b| {
            (a.pointer.as_str(), a.code.as_str(), a.message.as_str()).cmp(&(
                b.pointer.as_str(),
                b.code.as_str(),
                b.message.as_str(),
            ))
        });
        let result = serde_json::json!({
            "schema_version": 1,
            "valid": false,
            "diagnostics": sorted,
        });
        Self {
            errors: diagnostics_to_stage_errors(&sorted, 0),
            result: Some(result),
        }
    }

    pub fn single(code: ErrorCode, pointer: &str, message: impl Into<String>) -> Self {
        Self::from_diagnostics(vec![Diagnostic::new(code, pointer, message)])
    }
}

impl fmt::Display for StagefileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(primary) = self.errors.first() {
            write!(f, "{}: {}", primary.code, primary.message)
        } else {
            f.write_str("stagefile contract error")
        }
    }
}

impl std::error::Error for StagefileError {}

#[derive(Debug, Clone)]
pub struct LoadedStagefile {
    pub root: PathBuf,
    pub path: PathBuf,
    pub display_path: String,
    pub manifest: NormalizedManifest,
    pub manifest_sha256: String,
}

pub fn load_source(
    source: &str,
    root: &Path,
    display_path: &str,
) -> Result<LoadedStagefile, StagefileError> {
    let validation = validate_source(source);
    let Some(manifest) = validation.manifest else {
        return Err(StagefileError::from_diagnostics(validation.diagnostics));
    };
    if !validation.diagnostics.is_empty() {
        return Err(StagefileError::from_diagnostics(validation.diagnostics));
    }
    let manifest_sha256 = canonical::manifest_sha256(&manifest);
    Ok(LoadedStagefile {
        root: root.to_path_buf(),
        path: root.join(display_path),
        display_path: display_path.to_owned(),
        manifest,
        manifest_sha256,
    })
}
