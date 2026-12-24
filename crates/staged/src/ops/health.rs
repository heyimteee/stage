use super::*;
use crate::daemon::{HealthCadenceState, HealthFileSignature};

pub(crate) fn handle_health(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let result = refresh_health_snapshot(inner)?;
    Ok(inner.success_envelope("daemon.health", request, None, result))
}

/// Compute, persist and return one health snapshot. This is the single owner of
/// `state_root/health.json` (no duplicate runtime copy) and is called at startup, on a 5s
/// cadence, and by `daemon.health`.
pub fn refresh_health_snapshot(inner: &Arc<DaemonInner>) -> Result<Value, StageError> {
    let state_token = health_state_token(inner);
    let snapshot = health_snapshot(inner)?;
    let persisted = stage_core::redact::redact_response_value(&inner.redactor, &snapshot);
    inner.persist_health_snapshot(&persisted)?;
    record_health_refresh(inner, state_token);
    Ok(snapshot)
}

fn health_file_path(inner: &DaemonInner) -> PathBuf {
    inner.roots.state_root.join("health.json")
}

fn health_file_signature(inner: &DaemonInner) -> Option<HealthFileSignature> {
    let meta = fs::metadata(health_file_path(inner)).ok()?;
    let modified_ns = meta
        .modified()
        .ok()
        .and_then(|modified| {
            modified
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .ok()
        })
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    Some(HealthFileSignature {
        len: meta.len(),
        modified_ns,
    })
}

fn record_health_refresh(inner: &DaemonInner, state_token: u64) {
    let state = HealthCadenceState {
        state_token,
        file_signature: health_file_signature(inner),
    };
    *inner
        .health_cadence
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(state);
}

fn hash_path_state(hasher: &mut std::collections::hash_map::DefaultHasher, path: &Path) {
    use std::hash::Hash;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            true.hash(hasher);
            meta.len().hash(hasher);
            if let Ok(modified) = meta.modified() {
                if let Ok(duration) = modified.duration_since(std::time::SystemTime::UNIX_EPOCH) {
                    duration.as_nanos().hash(hasher);
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode().hash(hasher);
            }
        }
        Err(error) => {
            false.hash(hasher);
            error.raw_os_error().hash(hasher);
        }
    }
}

/// Cheap O(1) change token for the background cadence. It tracks event/log sequence and fixed
/// directory file metadata rather than scanning evidence bundles.
fn health_state_token(inner: &DaemonInner) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    inner.events.last_seq().hash(&mut hasher);
    inner
        .event_append_errors
        .load(Ordering::SeqCst)
        .hash(&mut hasher);
    inner
        .reconnects_total
        .load(Ordering::SeqCst)
        .hash(&mut hasher);
    let active_runs = inner
        .runs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .values()
        .filter(|handle| !handle.is_finished())
        .count();
    active_runs.hash(&mut hasher);
    let root = &inner.roots;
    let tracked = [
        root.evidence_root.clone(),
        root.evidence_root.join("runs"),
        root.evidence_root.join("runs/twin"),
        root.evidence_root.join("runs/shadow"),
        root.evidence_root.join("runs/bare"),
        root.evidence_root.join("composites"),
        root.evidence_root.join("staging"),
        root.evidence_root.join("pending-cleanup"),
        root.evidence_root.join("events.jsonl"),
        root.evidence_root.join("events-state.json"),
        root.host_lease_path(),
        root.state_root.join("stages"),
        root.journal_path(),
        root.state_root.join("journal.snapshot.json"),
        root.idempotency_path(),
        root.runtime_root.join("locks"),
    ];
    for path in &tracked {
        hash_path_state(&mut hasher, path);
    }
    hasher.finish()
}

pub(crate) fn health_refresh_needed(inner: &DaemonInner) -> bool {
    let state_token = health_state_token(inner);
    let file_signature = health_file_signature(inner);
    let current = HealthCadenceState {
        state_token,
        file_signature,
    };
    let previous = *inner
        .health_cadence
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    previous != Some(current)
}

fn validate_stage_runtime_views(state_root: &Path) -> Result<(), StageError> {
    let dir = state_root.join("stages");
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(StageError::new(
                ErrorCode::HostIoError,
                Phase::Report,
                format!("read stage runtime directory {}: {error}", dir.display()),
            ))
        }
    };
    for entry in entries {
        let entry = entry.map_err(|error| {
            StageError::new(
                ErrorCode::HostIoError,
                Phase::Report,
                format!("read stage runtime directory {}: {error}", dir.display()),
            )
        })?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|error| {
            StageError::new(
                ErrorCode::HostIoError,
                Phase::Report,
                format!("stat stage runtime state {}: {error}", path.display()),
            )
        })?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(StageError::new(
                ErrorCode::DaemonStateStale,
                Phase::Report,
                format!(
                    "stage runtime state {} is not a regular file",
                    path.display()
                ),
            ));
        }
        let text = std::fs::read_to_string(&path).map_err(|error| {
            StageError::new(
                ErrorCode::HostIoError,
                Phase::Report,
                format!("read stage runtime state {}: {error}", path.display()),
            )
        })?;
        let runtime: stage_core::lifecycle::StageRuntime =
            serde_json::from_str(&text).map_err(|error| {
                StageError::new(
                    ErrorCode::DaemonStateStale,
                    Phase::Report,
                    format!("stage runtime state {} is corrupt: {error}", path.display()),
                )
            })?;
        if runtime.schema_version != stage_core::lifecycle::STAGE_RUNTIME_SCHEMA_VERSION {
            return Err(StageError::new(
                ErrorCode::DaemonStateStale,
                Phase::Report,
                format!(
                    "stage runtime state {} has unsupported schema version {}",
                    path.display(),
                    runtime.schema_version
                ),
            ));
        }
        let filename = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("");
        if runtime.stage != filename {
            return Err(StageError::new(
                ErrorCode::DaemonStateStale,
                Phase::Report,
                format!(
                    "stage runtime state {} belongs to stage '{}'",
                    path.display(),
                    runtime.stage
                ),
            ));
        }
    }
    Ok(())
}

pub fn health_snapshot(inner: &Arc<DaemonInner>) -> Result<Value, StageError> {
    validate_stage_runtime_views(&inner.roots.state_root)?;
    let now = inner.now();
    let lease_path = inner.roots.host_lease_path();
    let lease_probe = HostLease::new(&lease_path).inspect();
    let (lease_held, lease_ok, lease_stale, lease_inspection, lease_error) = match lease_probe {
        Ok(info) => (
            info.holder.is_some() || info.claim_held,
            true,
            info.stale || (info.claim_held && info.holder_file_corrupt),
            serde_json::to_value(&info).unwrap_or(Value::Null),
            None,
        ),
        Err(error) => (false, false, true, Value::Null, Some(error)),
    };
    let pending_recovery = pending_recovery_snapshot(inner).map_err(|mut error| {
        error.message = format!(
            "{} ({})",
            error.message,
            inner.roots.journal_path().display()
        );
        error
    })?;
    let (lock_ok, stale_locks, lock_error): (bool, Vec<RuntimeLockInspection>, Option<StageError>) =
        match inspect_runtime_locks(&inner.roots.runtime_root) {
            Ok(inspections) => (
                true,
                inspections
                    .into_iter()
                    .filter(|lock| lock.stale || lock.problem.is_some())
                    .collect(),
                None,
            ),
            Err(error) => (false, Vec::new(), Some(error)),
        };
    let active_runs = inner
        .runs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .values()
        .filter(|handle| !handle.is_finished())
        .count();
    let events_path = inner.roots.evidence_root.join("events.jsonl");
    let event_probe = inner
        .events
        .read_after(None, &EventFilter::default(), Some(0), 200);
    let (event_ok, event_error) = match event_probe {
        Ok(_) => (true, None),
        Err(mut error) => {
            error.message = format!("{} ({})", error.message, events_path.display());
            (false, Some(error))
        }
    };
    let evidence_audit =
        stage_platform::evidence_ops::audit_evidence_tree(&inner.roots.evidence_root, false)?;
    let mut invalid_bundles = evidence_audit.invalid.clone();
    invalid_bundles.extend(evidence_audit.unreadable.iter().cloned());
    invalid_bundles.extend(evidence_audit.symlinks.iter().cloned());
    let events_failed = inner.event_append_errors.load(Ordering::SeqCst) > 0;

    // Viewer state comes from the observed persisted stage runtimes, never from evidence.
    let engine = any_engine(inner)?;
    let runtimes = engine.lifecycle_stages()?;
    let viewer_runtimes: Vec<&stage_core::lifecycle::StageRuntime> = runtimes
        .iter()
        .filter(|runtime| {
            runtime.viewer().generation > 0
                || matches!(
                    runtime.state,
                    stage_core::lifecycle::StageState::Starting
                        | stage_core::lifecycle::StageState::Up
                )
        })
        .collect();
    let viewer_wanted = !viewer_runtimes.is_empty();
    let viewer_connected = !viewer_runtimes.is_empty()
        && viewer_runtimes.iter().all(|runtime| {
            runtime.viewer().generation > 0 && runtime.viewer().connected_since.is_some()
        });
    let connected_since = viewer_runtimes
        .iter()
        .filter_map(|runtime| runtime.viewer().connected_since)
        .min();
    let capture_ok = !viewer_runtimes.is_empty()
        && viewer_runtimes
            .iter()
            .all(|runtime| runtime.viewer().capture_ok);
    let viewer_last_error = viewer_runtimes
        .iter()
        .filter_map(|runtime| {
            runtime
                .last_error()
                .map(|error| format!("{}: {}", error.code.as_str(), error.message))
        })
        .next();

    let status = if !event_ok || !invalid_bundles.is_empty() || !lock_ok {
        "unhealthy"
    } else if lease_held
        || !lease_ok
        || lease_stale
        || !pending_recovery.is_empty()
        || !stale_locks.is_empty()
        || events_failed
        || (viewer_wanted && !viewer_connected)
    {
        "degraded"
    } else {
        "ok"
    };
    let mut checks: Vec<Value> = Vec::new();
    checks.push(doctor_check_json(&if event_ok {
        DoctorCheck::pass("daemon.events", "daemon", "event log readable")
    } else {
        let error = event_error.as_ref();
        DoctorCheck::fail_summary(
            "daemon.events",
            "daemon",
            error
                .map(|error| error.code)
                .unwrap_or(ErrorCode::DaemonEventLogUnavailable),
            error
                .map(|error| error.message.clone())
                .unwrap_or_else(|| String::from("event log is not readable")),
            "inspect event log permissions and state",
        )
    }));
    checks.push(doctor_check_json(&if lease_ok && !lease_stale {
        if lease_held {
            DoctorCheck::warn(
                "lease",
                "runtime",
                Some(ErrorCode::PolicyLeaseConflict),
                "host lease held",
                None,
            )
        } else {
            DoctorCheck::pass("lease", "runtime", "host lease free")
        }
    } else {
        let message = lease_error
            .as_ref()
            .map(|error| format!("{} ({})", error.message, lease_path.display()))
            .unwrap_or_else(|| {
                format!(
                    "host lease state requires recovery ({})",
                    lease_path.display()
                )
            });
        DoctorCheck::fail_summary(
            "lease",
            "runtime",
            ErrorCode::DaemonRecoveryRequired,
            message,
            "Restore write access and retry; staged reconciles the lease in-process.",
        )
        .with_details(json!({"path": lease_path.display().to_string()}))
    }));
    checks.push(doctor_check_json(&if let Some(error) = &lock_error {
        DoctorCheck::fail_summary(
            "recovery",
            "runtime",
            error.code,
            format!("runtime lock inspection failed: {}", error.message),
            "Restore read access to runtime locks and retry; health cannot claim locks are free.",
        )
        .with_details(json!({
            "path": inner.roots.runtime_root.display().to_string(),
            "locks_ok": false,
        }))
    } else if pending_recovery.is_empty() && stale_locks.is_empty() {
        DoctorCheck::pass(
            "recovery",
            "runtime",
            "no pending recovery operations or stale locks",
        )
    } else {
        let message = if !pending_recovery.is_empty() {
            format!(
                "{} pending recovery operation(s) ({})",
                pending_recovery.len(),
                inner.roots.journal_path().display()
            )
        } else {
            format!(
                "{} stale lock(s) ({})",
                stale_locks.len(),
                inner.roots.runtime_root.display()
            )
        };
        DoctorCheck::fail_summary(
            "recovery",
            "runtime",
            ErrorCode::DaemonRecoveryRequired,
            message,
            "Restore write access and retry; staged reconciles in-process.",
        )
    }));
    checks.push(doctor_check_json(&if invalid_bundles.is_empty() {
        DoctorCheck::pass(
            "evidence",
            "evidence",
            format!(
                "{} evidence bundle metadata record(s) readable; byte-level integrity not checked",
                evidence_audit.bundles
            ),
        )
        .with_details(json!({
            "bundles": evidence_audit.bundles,
            "integrity": "not_checked",
            "root": inner.roots.evidence_root.display().to_string(),
        }))
    } else {
        DoctorCheck::fail_summary(
            "evidence",
            "evidence",
            ErrorCode::HarnessEvidenceIntegrityFailed,
            format!(
                "{} evidence bundle metadata record(s) unreadable or invalid: {}",
                invalid_bundles.len(),
                invalid_bundles.join("; ")
            ),
            "inspect evidence root permissions and recover the affected bundle",
        )
        .with_details(json!({"invalid": invalid_bundles}))
    }));
    checks.push(doctor_check_json(
        &if !viewer_wanted {
            DoctorCheck::pass(
                "viewer",
                "viewer",
                "no active stage viewer wanted (from stage runtime state)",
            )
        } else if viewer_connected {
            DoctorCheck::pass(
                "viewer",
                "viewer",
                "active stage viewer connected and capture-capable",
            )
        } else {
            DoctorCheck::warn(
                "viewer",
                "viewer",
                Some(ErrorCode::ViewerDisconnected),
                "active stage wants a viewer but it is disconnected",
                Some(Remediation::for_code(
                    ErrorCode::ViewerDisconnected,
                    "Run `stage up` or inspect the stage runtime state.",
                )),
            )
        }
        .with_details(json!({
            "observation_source": "stage_runtime",
            "wanted": viewer_wanted,
            "connected": viewer_connected,
            "capture_ok": capture_ok,
            "connected_since": connected_since,
        })),
    ));
    match stage_platform::disk::free_bytes(&inner.roots.evidence_root) {
        Some(free) if free < 100 * 1024 * 1024 => checks.push(json!({
            "id": "disk",
            "status": "fail",
            "code": "host.disk_pressure",
            "message": format!("{free} bytes free below evidence root"),
        })),
        Some(free) => checks.push(json!({
            "id": "disk",
            "status": if free < 1024 * 1024 * 1024 { "warn" } else { "pass" },
            "message": format!("{free} bytes free below evidence root"),
        })),
        None => checks.push(json!({
            "id": "disk",
            "status": "not_checked",
            "message": "filesystem free-space probe unavailable",
        })),
    }
    let recovery = inner
        .recovery_summary
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let result = json!({
        "schema_version": 1,
        "status": status,
        "build": env!("CARGO_PKG_VERSION"),
        "protocol_version": PROTOCOL_VERSION,
        "pid": std::process::id(),
        "instance_id": inner.instance_id,
        "backend": inner.backend,
        "backend_kind": inner.backend.kind,
        "started_at_unix": inner.started_at_unix,
        "started_at": stage_core::evidence_v2::format_timestamp(inner.started_at_unix),
        "uptime_s": now.saturating_sub(inner.started_at_unix),
        "socket_ok": true,
        "events_ok": event_ok,
        "last_event_seq": inner.events.last_seq(),
        "active_runs": active_runs,
        "host_lease_held": lease_held,
        "lease_status": if lease_ok && !lease_stale { "ok" } else { "error" },
        "lease_stale": lease_stale || !lease_ok,
        "lease": lease_inspection,
        "pending_recovery_ops": pending_recovery.len(),
        "pending_recovery": pending_recovery,
        "stale_locks": stale_locks.len(),
        "locks_ok": lock_ok,
        "recovery": recovery,
        "viewer": {
            "wanted": viewer_wanted,
            "connected": viewer_connected,
            "connected_since": connected_since,
            "reconnects": inner.reconnects_total.load(Ordering::SeqCst),
            "capture_ok": capture_ok,
            "last_error": viewer_last_error,
            "observation_source": "stage_runtime",
        },
        "checks": checks,
        "stale_after_ms": inner.config.limits.max_wait_ms.saturating_mul(2),
    });
    Ok(result)
}
