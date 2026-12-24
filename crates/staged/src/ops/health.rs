use super::*;

pub(crate) fn handle_health(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let result = health_snapshot(inner);
    inner.persist_health_snapshot(&result);
    Ok(inner.success_envelope("daemon.health", request, None, result))
}

pub fn health_snapshot(inner: &Arc<DaemonInner>) -> Value {
    let now = inner.now();
    let (lease_held, lease_ok, lease_stale, lease_inspection) =
        match HostLease::new(inner.roots.host_lease_path()).inspect() {
            Ok(info) => (
                info.holder.is_some() || info.claim_held,
                true,
                info.stale || (info.claim_held && info.holder_file_corrupt),
                serde_json::to_value(&info).unwrap_or(Value::Null),
            ),
            Err(_) => (false, false, false, Value::Null),
        };
    let pending_recovery = pending_recovery_snapshot(inner).unwrap_or_default();
    let stale_locks: Vec<RuntimeLockInspection> = inspect_runtime_locks(&inner.roots.runtime_root)
        .into_iter()
        .filter(|lock| lock.stale || lock.problem.is_some())
        .collect();
    let active_runs = inner
        .runs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .values()
        .filter(|handle| !handle.is_finished())
        .count();
    let event_ok = inner
        .events
        .read_after(None, &EventFilter::default(), Some(0), 200)
        .is_ok();
    let unverified_bundles = stage_core::evidence_v2::list_bundles(&inner.roots.evidence_root)
        .map(|bundles| bundles.iter().filter(|item| !item.verified).count())
        .unwrap_or(0);
    let events_failed = inner.event_append_errors.load(Ordering::SeqCst) > 0;
    let status = if !event_ok || unverified_bundles > 0 {
        "unhealthy"
    } else if lease_held
        || !lease_ok
        || lease_stale
        || !pending_recovery.is_empty()
        || !stale_locks.is_empty()
        || events_failed
    {
        "degraded"
    } else {
        "ok"
    };
    let mut checks: Vec<Value> = Vec::new();
    checks.push(doctor_check_json(&if event_ok {
        DoctorCheck::pass("daemon.events", "daemon", "event log readable")
    } else {
        DoctorCheck::fail_summary(
            "daemon.events",
            "daemon",
            ErrorCode::DaemonEventLogUnavailable,
            "event log is not readable",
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
        DoctorCheck::fail_summary(
            "lease",
            "runtime",
            ErrorCode::DaemonRecoveryRequired,
            "host lease state requires recovery",
            "Restore write access and retry; staged reconciles the lease in-process.",
        )
    }));
    checks.push(doctor_check_json(
        &if pending_recovery.is_empty() && stale_locks.is_empty() {
            DoctorCheck::pass(
                "recovery",
                "runtime",
                "no pending recovery operations or stale locks",
            )
        } else {
            DoctorCheck::fail_summary(
                "recovery",
                "runtime",
                ErrorCode::DaemonRecoveryRequired,
                "pending recovery operations or stale locks present",
                "Restore write access and retry; staged reconciles in-process.",
            )
        },
    ));
    checks.push(doctor_check_json(&if unverified_bundles == 0 {
        DoctorCheck::pass("evidence", "evidence", "all sealed bundles verified")
    } else {
        DoctorCheck::fail_summary(
            "evidence",
            "evidence",
            ErrorCode::HarnessEvidenceIntegrityFailed,
            format!("{unverified_bundles} bundle(s) failed integrity verification"),
            "inspect evidence root and restore from trusted copy",
        )
    }));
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
        "recovery": recovery,
        "viewer": {
            "wanted": false,
            "connected": false,
            "connected_since": Value::Null,
            "reconnects": inner.reconnects_total.load(Ordering::SeqCst),
            "capture_ok": unverified_bundles == 0,
            "last_error": Value::Null,
        },
        "checks": checks,
        "stale_after_ms": inner.config.limits.max_wait_ms.saturating_mul(2),
    });
    result
}
