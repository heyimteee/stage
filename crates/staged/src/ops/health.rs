use super::*;
use crate::daemon::EvidenceInventory;

pub(crate) fn handle_health(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let deep = request
        .params
        .get("deep")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // An explicit `daemon.health` request observes evidence fresh (O(evidence) by choice of
    // the caller); only the background cadence reads the daemon-maintained inventory.
    let result = refresh_health_snapshot_with_rescan(inner, true, deep)?;
    Ok(inner.success_envelope("daemon.health", request, None, result))
}

/// Compute, persist and return one health snapshot. This is the single owner of
/// `state_root/health.json` (no duplicate runtime copy). It runs at startup, on every
/// cadence (a heartbeat: readers treat a snapshot older than 2x cadence as stale), and for
/// `daemon.health`. Runtime locks are read uncached each time; evidence comes from the
/// daemon-maintained inventory, so this is O(locks), not O(evidence).
pub fn refresh_health_snapshot(inner: &Arc<DaemonInner>) -> Result<Value, StageError> {
    refresh_health_snapshot_with_rescan(inner, false, false)
}

pub(crate) fn refresh_health_snapshot_with_rescan(
    inner: &Arc<DaemonInner>,
    rescan_evidence: bool,
    deep: bool,
) -> Result<Value, StageError> {
    if rescan_evidence {
        // A failed scan is logged and recorded on the inventory, so the snapshot below is
        // unhealthy rather than silently reusing the previous inventory.
        inner.rescan_evidence_inventory_logged(deep);
    }
    let lock_observation = inspect_runtime_locks(&inner.roots.runtime_root);
    match health_snapshot_with_locks(inner, lock_observation) {
        Ok(snapshot) => {
            let persisted = stage_core::redact::redact_response_value(&inner.redactor, &snapshot);
            inner.persist_health_snapshot(&persisted)?;
            Ok(snapshot)
        }
        Err(error) => {
            // Never leave the previous "ok" record in place: persist an unhealthy record
            // carrying the reason, then report the failure.
            let failure = health_failure_snapshot(inner, &error);
            let persisted = stage_core::redact::redact_response_value(&inner.redactor, &failure);
            match inner.persist_health_snapshot(&persisted) {
                Ok(()) => Err(error),
                Err(persist_error) => {
                    let mut combined = error;
                    combined.message = format!(
                        "{}; the unhealthy health record could not be written: {}",
                        combined.message, persist_error.message
                    );
                    Err(combined)
                }
            }
        }
    }
}

// Intervals are validated in `Daemon::new`, so they are used as configured.
fn health_cadence_ms(inner: &DaemonInner) -> u64 {
    inner.config.health_refresh_ms
}

fn health_full_rescan_interval_ms(inner: &DaemonInner) -> u64 {
    inner.config.evidence_rescan_ms
}

fn health_full_rescan_due(inner: &DaemonInner) -> bool {
    let now_ms = inner.clock.now_unix_ms();
    let last = inner.evidence_full_scan_attempt_ms.load(Ordering::SeqCst);
    last == 0 || now_ms >= last.saturating_add(health_full_rescan_interval_ms(inner))
}

/// One cadence step: always writes a fresh snapshot; rescans evidence only when the slower
/// validated interval is due.
pub(crate) fn health_cadence_tick(inner: &Arc<DaemonInner>) -> Result<(), StageError> {
    let rescan = health_full_rescan_due(inner);
    refresh_health_snapshot_with_rescan(inner, rescan, false).map(|_| ())
}

/// Full metadata scan of the evidence tree. Called by daemon write/prune/import/pin paths,
/// startup derivation, the slower validated cadence and `--deep`.
pub(crate) fn rescan_evidence_inventory(
    inner: &DaemonInner,
    deep: bool,
) -> Result<EvidenceInventory, StageError> {
    let now_unix = inner.now();
    let now_ms = inner.clock.now_unix_ms();
    inner
        .evidence_full_scan_attempt_ms
        .store(now_ms, Ordering::SeqCst);
    let audit = stage_platform::evidence_ops::audit_evidence_tree(&inner.roots.evidence_root, deep);
    let (inventory, failure) = match audit {
        Ok(audit) => (
            EvidenceInventory {
                schema_version: 1,
                bundles: audit.bundles,
                twin: audit.twin,
                shadow: audit.shadow,
                bare: audit.bare,
                composite: audit.composite,
                bytes: audit.bytes,
                invalid: audit.invalid,
                unreadable: audit.unreadable,
                symlinks: audit.symlinks,
                scanned_at_unix: now_unix,
                deep,
                error: None,
            },
            None,
        ),
        Err(error) => {
            let mut inventory = inner
                .evidence_inventory
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            inventory.schema_version = 1;
            inventory.scanned_at_unix = now_unix;
            inventory.deep = deep;
            inventory.error = Some(error.message.clone());
            (inventory, Some(error))
        }
    };
    {
        *inner
            .evidence_inventory
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = inventory.clone();
    }
    inner.evidence_scan_count.fetch_add(1, Ordering::SeqCst);
    let persist = (|| -> Result<(), StageError> {
        let mut text = serde_json::to_string_pretty(&inventory).map_err(|error| {
            StageError::new(
                ErrorCode::HarnessInternalError,
                Phase::Report,
                format!("evidence inventory json: {error}"),
            )
        })?;
        text.push('\n');
        stage_platform::store::write_derived_view(
            &inner.roots.state_root.join("evidence-inventory.json"),
            text.as_bytes(),
            0o600,
        )
    })();
    stage_core::durable::handle_derived_view_failure("daemon.evidence_inventory_persist", persist);
    match failure {
        Some(error) => Err(error),
        None => Ok(inventory),
    }
}

fn health_failure_snapshot(inner: &DaemonInner, error: &StageError) -> Value {
    let now = inner.now();
    let now_ms = inner.clock.now_unix_ms();
    let cadence_ms = health_cadence_ms(inner);
    json!({
        "schema_version": 1,
        "status": "unhealthy",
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
        "last_event_seq": inner.events.last_seq(),
        "refreshed_at_unix": now,
        "refreshed_at_unix_ms": now_ms,
        "health_cadence_ms": cadence_ms,
        "stale_after_ms": cadence_ms.saturating_mul(2),
        "refresh_error": {
            "code": error.code.as_str(),
            "message": error.message,
        },
        "reason": error.message,
        "checks": [{
            "id": "daemon.health",
            "category": "daemon",
            "status": "fail",
            "code": error.code.as_str(),
            "message": format!("health refresh failed: {}", error.message),
            "remediation": null,
        }],
    })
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

fn health_snapshot_with_locks(
    inner: &Arc<DaemonInner>,
    lock_observation: Result<Vec<RuntimeLockInspection>, StageError>,
) -> Result<Value, StageError> {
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
        match lock_observation {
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
    let inventory = inner
        .evidence_inventory
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let mut invalid_bundles = inventory.invalid.clone();
    invalid_bundles.extend(inventory.unreadable.iter().cloned());
    invalid_bundles.extend(inventory.symlinks.iter().cloned());
    if let Some(error) = &inventory.error {
        invalid_bundles.push(format!("evidence scan failed: {error}"));
    }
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
                "{} evidence bundle metadata record(s) indexed ({} bytes); byte-level integrity not checked",
                inventory.bundles, inventory.bytes
            ),
        )
        .with_details(json!({
            "bundles": inventory.bundles,
            "bytes": inventory.bytes,
            "twin": inventory.twin,
            "shadow": inventory.shadow,
            "bare": inventory.bare,
            "composite": inventory.composite,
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
        .with_details(json!({
            "bundles": inventory.bundles,
            "bytes": inventory.bytes,
            "invalid": invalid_bundles,
        }))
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
    let status = status_with_checks(status, &checks);
    let recovery = inner
        .recovery_summary
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let cadence_ms = health_cadence_ms(inner);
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
        "refreshed_at_unix": now,
        "refreshed_at_unix_ms": inner.clock.now_unix_ms(),
        "health_cadence_ms": cadence_ms,
        "evidence": {
            "bundles": inventory.bundles,
            "bytes": inventory.bytes,
            "twin": inventory.twin,
            "shadow": inventory.shadow,
            "bare": inventory.bare,
            "composite": inventory.composite,
            "scanned_at_unix": inventory.scanned_at_unix,
            "deep": inventory.deep,
            "full_rescan_interval_ms": health_full_rescan_interval_ms(inner),
            "invalid_count": invalid_bundles.len(),
        },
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
        "stale_after_ms": cadence_ms.saturating_mul(2),
    });
    Ok(result)
}

/// A snapshot is never `ok`/`degraded` while any check reports `fail`.
fn status_with_checks(status: &'static str, checks: &[Value]) -> &'static str {
    if checks
        .iter()
        .any(|check| check.get("status").and_then(Value::as_str) == Some("fail"))
    {
        "unhealthy"
    } else {
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_fail_check_makes_the_snapshot_unhealthy() {
        let checks = vec![
            json!({"id": "a", "status": "pass"}),
            json!({"id": "disk", "status": "fail"}),
        ];
        assert_eq!(status_with_checks("ok", &checks), "unhealthy");
        assert_eq!(status_with_checks("degraded", &checks), "unhealthy");
        let healthy = vec![json!({"id": "a", "status": "warn"})];
        assert_eq!(status_with_checks("ok", &healthy), "ok");
    }
}
