use super::*;

pub(crate) fn handle_health(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let deep = request
        .params
        .get("deep")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // Only `deep` pays for a full evidence rescan; otherwise the daemon-maintained inventory
    // plus the uncached structural and lock checks answer.
    let result = if deep {
        // `deep` requests a full metadata rescan, not byte verification (that is
        // `doctor --deep`).
        refresh_health_snapshot_with_rescan(inner, true, false)?
    } else {
        refresh_health_snapshot(inner)?
    };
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
    let rescan = health_full_rescan_due(inner) || inventory_is_dirty(inner);
    refresh_health_snapshot_with_rescan(inner, rescan, false).map(|_| ())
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
            json_value(&info)?,
            None,
        ),
        Err(error) => (false, false, true, Value::Null, Some(error)),
    };
    let mut journal_ok = true;
    let mut journal_error: Option<StageError> = None;
    let pending_recovery = match pending_recovery_snapshot(inner) {
        Ok(pending) => pending,
        Err(mut error) => {
            error.message = format!(
                "{} ({})",
                error.message,
                inner.roots.journal_path().display()
            );
            journal_ok = false;
            journal_error = Some(error);
            Vec::new()
        }
    };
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
    let event_probe = inner.events.validate_all().and_then(|()| {
        inner
            .events
            .read_after(None, &EventFilter::default(), Some(0), 200)
    });
    let (event_ok, event_error) = match event_probe {
        Ok(_) => (true, None),
        Err(mut error) => {
            error.message = format!("{} ({})", error.message, events_path.display());
            (false, Some(error))
        }
    };
    let inventory = inventory_snapshot(inner);
    let mut invalid_bundles = inventory.invalid.clone();
    invalid_bundles.extend(inventory.unreadable.iter().cloned());
    invalid_bundles.extend(inventory.symlinks.iter().cloned());
    // Uncached structural check: a handful of stats, independent of the bundle count.
    let top_level =
        stage_platform::evidence_ops::evidence_top_level_problems(&inner.roots.evidence_root);
    let top_level_problems = top_level.len();
    invalid_bundles.extend(top_level);
    let invalid_total = inventory.invalid_total
        + inventory.unreadable_total
        + inventory.symlinks_total
        + top_level_problems;
    let invalid_total = invalid_total + usize::from(inventory.error.is_some());
    if let Some(error) = &inventory.error {
        invalid_bundles.push(format!("evidence scan failed: {error}"));
    }
    let events_failed = inner.event_append_errors.load(Ordering::SeqCst) > 0;

    // Viewer state comes from the observed persisted stage runtimes, never from evidence.
    let mut engine_ok = true;
    let mut engine_error: Option<StageError> = None;
    let (runtimes, probe_engine) = match any_engine(inner) {
        Ok(engine) => match engine.lifecycle_stages() {
            Ok(runtimes) => (runtimes, Some(engine)),
            Err(error) => {
                engine_ok = false;
                engine_error = Some(error);
                (Vec::new(), Some(engine))
            }
        },
        Err(error) => {
            engine_ok = false;
            engine_error = Some(error);
            (Vec::new(), None)
        }
    };
    let mut stage_views = Vec::new();
    let mut viewer_wanted = false;
    let mut viewer_connected = false;
    let mut viewer_generation = 0u64;
    let mut viewer_connected_since = None;
    let mut viewer_capture_ok = true;
    let mut viewer_probe_failed = false;
    let mut viewer_probe_error_code: Option<ErrorCode> = None;
    let mut viewer_probe_error_message: Option<String> = None;
    let mut viewer_probe_checks: Vec<Value> = Vec::new();
    let mut session_present = false;
    let mut session_login_epoch = None;
    let mut session_taint: Vec<String> = Vec::new();
    let mut stage_state = "down";
    for runtime in &runtimes {
        let state_text = runtime.state.as_str();
        let active = matches!(
            runtime.state,
            stage_core::lifecycle::StageState::Ready | stage_core::lifecycle::StageState::Running
        );
        let viewer = runtime.viewer();
        let mut connected = active && viewer.generation > 0 && viewer.owner_pid.is_some();
        let mut view_capture_ok = connected && viewer.capture_ok;
        let mut probe_error: Option<String> = None;
        if connected {
            if let Some(engine) = probe_engine.as_ref() {
                let mode = runtime
                    .mode()
                    .unwrap_or_else(|| engine.platform().mode_id());
                let ctx = OpContext::new(
                    "health-viewer-probe",
                    "health-viewer-probe",
                    runtime.stage.clone(),
                    mode,
                    inner.roots.run_root_base.join("health-viewer-probe"),
                );
                let binding = ViewerBinding {
                    generation: viewer.generation,
                    owner_pid: viewer.owner_pid.unwrap_or(u32::MIN),
                    connected_since: viewer.connected_since.unwrap_or(u64::MIN),
                };
                match engine.platform().viewer.verify_ready(&ctx, &binding) {
                    Ok(()) => {}
                    Err(error) => {
                        connected = false;
                        view_capture_ok = false;
                        viewer_probe_failed = true;
                        viewer_probe_error_code = Some(error.code);
                        viewer_probe_error_message = Some(error.message.clone());
                        probe_error = Some(error.message.clone());
                        viewer_probe_checks.push(json!({
                            "id": "viewer.state",
                            "status": "warn",
                            "stage": runtime.stage,
                            "code": error.code.as_str(),
                            "message": error.message,
                        }));
                    }
                }
            }
        }
        if active {
            if !viewer_wanted {
                viewer_connected = connected;
            } else {
                viewer_connected &= connected;
            }
            viewer_wanted = true;
            viewer_generation = viewer.generation;
            viewer_connected_since = viewer.connected_since;
            viewer_capture_ok = view_capture_ok;
            session_present = true;
            session_login_epoch = runtime.session().login_epoch;
            stage_state = state_text;
        }
        if !runtime.session().taint.is_empty() {
            session_taint.extend(runtime.session().taint.clone());
            viewer_capture_ok = false;
            view_capture_ok = false;
            if stage_state == "down" {
                stage_state = state_text;
            }
        }
        stage_views.push(json!({
            "stage": runtime.stage,
            "state": state_text,
            "mode": runtime.mode(),
            "epoch": runtime.epoch,
            "session": {
                "present": active,
                "login_epoch": runtime.session().login_epoch,
                "tainted": runtime.session().taint,
            },
            "viewer": {
                "wanted": active,
                "connected": connected,
                "generation": viewer.generation,
                "owner_pid": viewer.owner_pid,
                "connected_since": viewer.connected_since,
                "capture_ok": view_capture_ok && runtime.session().taint.is_empty(),
                "probe_error": probe_error,
            },
            "last_error": runtime.last_error(),
        }));
    }
    let viewer_runtimes = &runtimes;
    let connected_since = viewer_connected_since;
    let capture_ok = viewer_capture_ok;
    let viewer_reconnecting = viewer_wanted && !viewer_connected;
    let viewer_last_error = viewer_runtimes
        .iter()
        .filter_map(|runtime| {
            runtime
                .last_error()
                .map(|error| format!("{}: {}", error.code.as_str(), error.message))
        })
        .next();
    let viewer_stage_count = stage_views
        .iter()
        .filter(|view| view["viewer"]["wanted"] == true)
        .count();

    let status = if !event_ok || invalid_total > 0 || !lock_ok || !journal_ok || !engine_ok {
        "unhealthy"
    } else if lease_held
        || !lease_ok
        || lease_stale
        || !pending_recovery.is_empty()
        || !stale_locks.is_empty()
        || events_failed
        || viewer_reconnecting
        || viewer_probe_failed
        || !session_taint.is_empty()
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
    })?);
    if let Some(error) = &journal_error {
        checks.push(json!({
            "id": "recovery.state",
            "status": "fail",
            "code": error.code.as_str(),
            "message": error.message,
        }));
    }
    if let Some(error) = &engine_error {
        checks.push(json!({
            "id": "journal.state",
            "status": "fail",
            "code": error.code.as_str(),
            "message": error.message,
        }));
    }
    checks.extend(viewer_probe_checks);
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
    })?);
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
    })?);
    checks.push(doctor_check_json(&if invalid_total == 0 && inventory.dirty {
        // A mutation the inventory does not track as a delta happened: the counts below may be
        // stale until the pending rescan lands, so this is neither pass nor fail.
        DoctorCheck::warn(
            "evidence",
            "evidence",
            None,
            format!(
                "evidence inventory is dirty ({} bundle record(s) as of the last scan); rescan pending",
                inventory.bundles
            ),
            None,
        )
        .with_details(json!({
            "bundles": inventory.bundles,
            "bytes": inventory.bytes,
            "dirty": true,
            "integrity": "not_checked",
            "root": inner.roots.evidence_root.display().to_string(),
        }))
    } else if invalid_total == 0 {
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
                invalid_total,
                invalid_bundles.join("; ")
            ),
            "inspect evidence root permissions and recover the affected bundle",
        )
        .with_details(json!({
            "bundles": inventory.bundles,
            "bytes": inventory.bytes,
            "invalid": invalid_bundles,
        }))
    })?);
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
    )?);
    let viewer_state_check = if !viewer_wanted {
        DoctorCheck::pass("viewer.state", "runtime", "no persistent viewer is active").with_details(
            json!({
                "wanted": false,
                "connected": false,
                "tainted": session_taint.clone(),
            }),
        )
    } else if viewer_probe_failed {
        let code = viewer_probe_error_code.unwrap_or(ErrorCode::ViewerCaptureBroken);
        DoctorCheck::warn(
            "viewer.state",
            "runtime",
            Some(code),
            viewer_probe_error_message
                .clone()
                .unwrap_or_else(|| String::from("persistent viewer probe failed")),
            Some(Remediation::for_code(
                code,
                "Reset the stage session; a dropped or unverifiable viewer must not be silently reattached.",
            )),
        )
        .with_details(json!({
            "wanted": viewer_wanted,
            "connected": viewer_connected,
            "capture_ok": capture_ok,
            "tainted": session_taint.clone(),
            "stages": stage_views.clone(),
        }))
    } else if viewer_connected && session_taint.is_empty() {
        DoctorCheck::pass(
            "viewer.state",
            "runtime",
            "active stage viewer connected and capture-capable",
        )
        .with_details(json!({
            "wanted": true,
            "connected": true,
            "capture_ok": capture_ok,
            "tainted": session_taint.clone(),
            "stages": stage_views.clone(),
        }))
    } else {
        DoctorCheck::warn(
            "viewer.state",
            "runtime",
            Some(ErrorCode::ViewerDisconnected),
            "active stage wants a viewer but it is disconnected or tainted",
            Some(Remediation::for_code(
                ErrorCode::ViewerDisconnected,
                "Run `stage up` or inspect the stage runtime state.",
            )),
        )
        .with_details(json!({
            "wanted": viewer_wanted,
            "connected": viewer_connected,
            "capture_ok": capture_ok,
            "tainted": session_taint.clone(),
            "stages": stage_views.clone(),
        }))
    };
    checks.push(doctor_check_json(&viewer_state_check)?);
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
    let daemon_view = json!({
        "status": status,
        "pid": std::process::id(),
        "instance_id": inner.instance_id,
        "started_at_unix": inner.started_at_unix,
        "uptime_s": now.saturating_sub(inner.started_at_unix),
        "socket_ok": true,
    });
    let viewer_view = json!({
        "wanted": viewer_wanted,
        "connected": viewer_connected,
        "generation": viewer_generation,
        "connected_since": connected_since,
        "reconnects": inner.reconnects_total.load(Ordering::SeqCst),
        "capture_ok": capture_ok,
        "dropped": viewer_reconnecting,
        "tainted": !session_taint.is_empty(),
        "stages": viewer_stage_count,
        "last_error": viewer_last_error,
        "observation_source": "stage_runtime",
    });
    let session_view = json!({
        "present": session_present,
        "state": stage_state,
        "login_epoch": session_login_epoch,
        "tainted": session_taint,
    });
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
        "daemon": daemon_view,
        "socket_ok": true,
        "events_ok": event_ok,
        "journal_ok": journal_ok,
        "engine_ok": engine_ok,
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
            "invalid_count": invalid_total,
            "generation": inventory.generation,
            "dirty": inventory.dirty,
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
        "viewer": viewer_view,
        "session": session_view,
        "stages": stage_views,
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
