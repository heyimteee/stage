//! R23 redacted evidence and diagnostics export. Redaction uses the shared Area 01/09 redactor
//! (`stage_core::redact`) before anything leaves the host. Export bundles are written atomically.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use crate::approvals::{approvals_path, list_requests};
use crate::events::{events_path, read_events};
use crate::evidence::{list_evidence, read_evidence_verdict};
use crate::lease::{lease_path, status as lease_status, LeaseState};
use crate::redact::{ObservedIdentities, Redactor};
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
/// stage registry, approvals queue and a tail of the event stream. Local-v2 callers must use
/// [`build_export_bundle_with_identity`] with observed console/stage identities; this entry point
/// refuses local-v2 configs rather than redacting with an empty console name.
pub fn build_export_bundle(
    cfg: &Config,
    id_or_path: &str,
    include_events: usize,
    now_unix: u64,
    redactor: &Redactor,
) -> Result<Value> {
    match cfg.host_topology() {
        crate::config::HostTopology::RemoteControllerV0 => {
            ObservedIdentities::new(&cfg.mac.console_user, &cfg.stage.account)
                .map_err(Error::Config)?;
        }
        crate::config::HostTopology::LocalV2 => {
            return Err(Error::Config(
                "local-v2 evidence export requires observed console/stage identities from the host platform"
                    .into(),
            ))
        }
    }
    build_export_bundle_with_redactor(cfg, id_or_path, include_events, now_unix, redactor)
}

/// Assemble a redacted export with validated observed console/stage identities and configured
/// stage secret redaction.
pub fn build_export_bundle_with_identity(
    cfg: &Config,
    id_or_path: &str,
    include_events: usize,
    now_unix: u64,
    identity: &ObservedIdentities,
) -> Result<Value> {
    let mut known_secrets = Vec::new();
    let configured_secret = cfg.stage.secret_file.trim();
    if !configured_secret.is_empty() {
        let secret_path = crate::config::expand_path(configured_secret);
        if !secret_path.is_absolute() {
            return Err(Error::Config(format!(
                "stage.secret_file must be an absolute or ~/-prefixed path, got {configured_secret:?}"
            )));
        }
        let text = std::fs::read_to_string(&secret_path).map_err(|error| {
            Error::Config(format!(
                "configured stage secret file could not be read: {error}"
            ))
        })?;
        let trimmed = text.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            return Err(Error::Config(String::from(
                "configured stage secret file is empty",
            )));
        }
        known_secrets.push(trimmed.to_owned());
    }
    let redactor = Redactor::for_observed_identities(identity, Vec::new())
        .map_err(|error| Error::Config(error.message.clone()))?
        .with_known_secrets(&known_secrets);
    build_export_bundle_with_redactor(cfg, id_or_path, include_events, now_unix, &redactor)
}

fn build_export_bundle_with_redactor(
    cfg: &Config,
    id_or_path: &str,
    include_events: usize,
    now_unix: u64,
    redactor: &Redactor,
) -> Result<Value> {
    let artifact_path = resolve_artifact_path(cfg, id_or_path)?;
    let artifact = read_evidence_verdict(cfg, id_or_path)?;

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

    let bundle = json!({
        "schema_version": 1,
        "exported_at_unix": now_unix,
        "artifact_path": artifact_path,
        "artifact": artifact,
        "lease": lease_value,
        "stages": stages,
        "approvals": approvals,
        "recent_events": recent_events,
    });
    // Redact the complete exported value so every string field (including artifact_path) goes
    // through the observed-identity, home-path and secret redactor.
    Ok(redactor.scrub_value(&bundle))
}

/// Atomically write an export bundle as pretty JSON (temp file + rename).
pub fn write_export_bundle(path: &Path, bundle: &Value) -> Result<()> {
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
