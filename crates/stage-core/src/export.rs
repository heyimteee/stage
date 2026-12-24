//! R23 redacted evidence and diagnostics export. Redaction uses the shared Area 01/09 redactor
//! (`stage_core::redact`) before anything leaves the host. Export bundles are written atomically.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use crate::approvals::{approvals_path, list_requests};
use crate::events::{events_path, read_events};
use crate::evidence::{list_evidence, read_evidence_verdict};
use crate::lease::{lease_path, status as lease_status, LeaseState};
use crate::redact::Redactor;
use crate::registry::{list_stages, registry_path};
use crate::{Config, Error, Result};

fn resolve_artifact_path(cfg: &Config, id_or_path: &str) -> Result<PathBuf> {
    let path = Path::new(id_or_path);
    if path.is_file() {
        return Ok(path.to_path_buf());
    }
    if path.is_dir() {
        let verdict = path.join("verdict.json");
        if verdict.is_file() {
            return Ok(verdict);
        }
        return Err(Error::Config(format!(
            "evidence directory {} has no verdict.json",
            path.display()
        )));
    }
    let root = cfg.evidence_root();
    let root_relative = root.join(id_or_path);
    if root_relative.is_file() {
        return Ok(root_relative);
    }
    if root_relative.is_dir() {
        let verdict = root_relative.join("verdict.json");
        if verdict.is_file() {
            return Ok(verdict);
        }
    }
    if let Some(summary) = list_evidence(cfg, None, None)?
        .into_iter()
        .find(|summary| summary.id == id_or_path)
    {
        return Ok(summary.path);
    }
    Err(Error::Config(format!("evidence not found: {id_or_path}")))
}

/// Assemble a redacted R23 export bundle for one evidence artifact plus the current lease,
/// stage registry, approvals queue and a tail of the event stream.
pub fn build_export_bundle(
    cfg: &Config,
    id_or_path: &str,
    include_events: usize,
    now_unix: u64,
    redactor: &Redactor,
) -> Result<Value> {
    let artifact_path = resolve_artifact_path(cfg, id_or_path)?;
    let artifact = read_evidence_verdict(cfg, id_or_path)?;
    let redact = |value: &Value| redactor.scrub_value(value);

    let lease_value = match lease_status(&lease_path(cfg), now_unix)? {
        None => json!({"held": false, "state": null, "lease": null}),
        Some((lease, state)) => json!({
            "held": state == LeaseState::Active,
            "state": state,
            "lease": lease,
        }),
    };
    let stages = serde_json::to_value(list_stages(&registry_path(cfg), true)?)
        .map_err(|error| Error::Config(format!("stages json: {error}")))?;
    let approvals =
        serde_json::to_value(list_requests(&approvals_path(cfg), None, None, now_unix)?)
            .map_err(|error| Error::Config(format!("approvals json: {error}")))?;
    let mut events = read_events(&events_path(cfg), None, None, None, None)?;
    if events.len() > include_events {
        events = events.split_off(events.len() - include_events);
    }
    let recent_events = serde_json::to_value(events)
        .map_err(|error| Error::Config(format!("events json: {error}")))?;

    Ok(json!({
        "schema_version": 1,
        "exported_at_unix": now_unix,
        "artifact_path": artifact_path,
        "artifact": redact(&artifact),
        "lease": redact(&lease_value),
        "stages": redact(&stages),
        "approvals": redact(&approvals),
        "recent_events": redact(&recent_events),
    }))
}

/// Atomically write an export bundle as pretty JSON (temp file + rename).
pub fn write_export_bundle(path: &Path, bundle: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("export.json")),
        std::process::id(),
        nanos
    ));
    let text = serde_json::to_string_pretty(bundle)
        .map_err(|error| Error::Config(format!("export json: {error}")))?;
    std::fs::write(&tmp, text)?;
    if let Err(error) = std::fs::rename(&tmp, path) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "returns the rename error; failing to clean up the temp file is secondary and cannot displace it"
        )]
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::Io(error));
    }
    Ok(())
}
