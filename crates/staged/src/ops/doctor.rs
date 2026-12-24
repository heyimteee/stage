use super::*;

pub(crate) fn doctor_bundle_target(out: &str) -> PathBuf {
    let path = PathBuf::from(out);
    if out.ends_with('/') || path.is_dir() {
        path.join("doctor.stage-diag.tar.gz")
    } else {
        path
    }
}

pub(crate) fn write_doctor_bundle(
    inner: &DaemonInner,
    report: &Value,
    out: &str,
    _now_unix: u64,
) -> Result<Value, StageError> {
    let log_tail = inner.daemon_log.tail(50)?;
    let redactor = stage_platform::config::boundary_redactor();
    let stable_timestamp =
        evidence_ops::deterministic_evidence_timestamp(&inner.roots.evidence_root)?;
    let (entries, redacted_fields) =
        evidence_ops::doctor_bundle_entries(report, &redactor, stable_timestamp, log_tail)?;
    let path = doctor_bundle_target(out);
    let bytes = evidence_archive::write_diagnostic_archive(&path, entries)?;
    let pruned = evidence_ops::prune_doctor_bundles(
        &inner.roots.evidence_root,
        evidence_ops::RETENTION_DOCTOR_BUNDLES,
    );
    if let Err(error) = pruned {
        return Err(request_error(
            ErrorCode::HostIoError,
            format!("prune doctor bundles: {}", error.message),
        ));
    }
    Ok(json!({
        "path": path.to_string_lossy(),
        "bytes": bytes,
        "deterministic": true,
        "redacted": true,
        "redacted_fields": redacted_fields,
        "rules_version": stage_core::redact::REDACTION_RULES_VERSION,
        "excludes": ["visual-artifacts", "raw-logs", "secrets"],
    }))
}

pub(crate) fn handle_doctor(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    handle_doctor_named(inner, request, "doctor")
}

pub(crate) fn handle_doctor_bundle(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    handle_doctor_named(inner, request, "doctor.bundle")
}

pub(crate) fn handle_doctor_fix(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    handle_doctor_named(inner, request, "doctor.fix")
}

pub(crate) fn doctor_check_json(check: &DoctorCheck) -> Value {
    let mut value = serde_json::to_value(check).unwrap_or(Value::Null);
    if let Some(object) = value.as_object_mut() {
        object.insert(String::from("status"), json!(check.status.as_str()));
        if check.code.is_none() {
            object.insert(String::from("code"), Value::Null);
        }
        if check.remediation.is_none() {
            object.insert(String::from("remediation"), Value::Null);
        }
    }
    value
}

pub(crate) fn handle_doctor_named(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    operation: &str,
) -> Result<ErrorEnvelope, StageError> {
    let offline = request
        .params
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && request.params.get("online").and_then(Value::as_bool) != Some(true);
    let deep = request
        .params
        .get("deep")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let fix = operation == "doctor.fix"
        || request
            .params
            .get("fix")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let mode = match request.params.get("mode").and_then(Value::as_str) {
        Some(text) => Some(parse_mode(text)?),
        None => None,
    };
    let mut checks = Vec::new();
    let now_unix = inner.now();
    checks.push(
        DoctorCheck::pass("config", "config", "daemon runtime configuration validated")
            .with_details(json!({
                "protocol_version": PROTOCOL_VERSION,
                "backend": inner.backend.kind,
                "limits": inner.config.limits,
            })),
    );
    let loaded = load_manifest(inner, &request.params);
    match &loaded {
        Ok(_) => {
            checks.push(DoctorCheck::pass(
                "config.stagefile",
                "config",
                "Stagefile discovered and valid",
            ));
            checks.push(DoctorCheck::pass(
                "stagefile",
                "stagefile",
                "Stagefile discovered and valid",
            ));
        }
        Err(error) => {
            checks.push(DoctorCheck::warn(
                "config.stagefile",
                "config",
                Some(error.code),
                error.message.clone(),
                None,
            ));
            checks.push(DoctorCheck::warn(
                "stagefile",
                "stagefile",
                Some(error.code),
                error.message.clone(),
                None,
            ));
        }
    }
    checks.push(
        DoctorCheck::pass("platform", "host", "daemon backend platform bundled")
            .with_details(json!({"backend": inner.backend.kind})),
    );
    match &loaded {
        Ok(loaded_stagefile) => match build_plan_for(loaded_stagefile, &request.params, None) {
            Ok(outcome) => match outcome.plan.lock.status {
                stage_core::stagefile::LockStatus::Current => checks.push(
                    DoctorCheck::pass(
                        "lockfile",
                        "lockfile",
                        "Stagefile.lock matches the manifest, files and plan hash",
                    )
                    .with_details(json!({
                        "status": "current",
                        "plan_hash": outcome.plan.plan_hash,
                        "lockfile_sha256": outcome.plan.lock.sha256,
                    })),
                ),
                stage_core::stagefile::LockStatus::Missing => {
                    checks.push(DoctorCheck::warn_summary(
                        "lockfile",
                        "lockfile",
                        Some(ErrorCode::ConfigLockMissing),
                        "Stagefile.lock is missing; plan has not been pinned",
                        Some("Run `stage lock` to pin manifest/file hashes and plan_hash."),
                    ))
                }
                stage_core::stagefile::LockStatus::Stale => checks.push(DoctorCheck::fail_summary(
                    "lockfile",
                    "lockfile",
                    ErrorCode::ConfigPlanStale,
                    "Stagefile.lock is stale relative to the Stagefile or inputs",
                    "Re-plan and run `stage lock` before running tests.",
                )),
            },
            Err(error) => checks.push(DoctorCheck::warn(
                "lockfile",
                "lockfile",
                Some(error.code),
                error.message,
                None,
            )),
        },
        Err(_) => checks.push(DoctorCheck::not_checked(
            "lockfile",
            "lockfile",
            "lockfile/provenance consistency not checked without a valid manifest",
        )),
    }
    match HostLease::new(inner.roots.host_lease_path()).inspect() {
        Ok(info) if info.stale => {
            let detail = match &info.holder {
                Some(holder) => format!(
                    "stale host lease record held by {} for operation {} (pid {}, claim_held={})",
                    holder.owner, holder.op_id, holder.pid, info.claim_held
                ),
                None => format!(
                    "stale or unreadable host lease metadata present (claim_held={})",
                    info.claim_held
                ),
            };
            checks.push(
                DoctorCheck::fail_summary(
                    "lease.state",
                    "runtime",
                    ErrorCode::DaemonRecoveryRequired,
                    detail,
                    "Restore write access and retry the operation; staged reconciles the stale lease in-process. Never force-release another owner's lease.",
                )
                .with_details(serde_json::to_value(&info).unwrap_or(Value::Null)),
            );
        }
        Ok(info) if info.claim_held || info.holder.is_some() => {
            let message = match &info.holder {
                Some(holder) if now_unix > holder.expires_at_unix => format!(
                    "host lease holder alive past TTL: {} held by {} until {}",
                    holder.op_id, holder.owner, holder.expires_at_unix
                ),
                Some(holder) => format!(
                    "host lease held by {} by live flock until {}",
                    holder.owner, holder.expires_at_unix
                ),
                None => {
                    String::from("host lease claim held by live flock; holder metadata unreadable")
                }
            };
            checks.push(
                DoctorCheck::warn(
                    "lease.state",
                    "runtime",
                    Some(ErrorCode::PolicyLeaseConflict),
                    message,
                    None,
                )
                .with_details(json!({
                    "inspection": serde_json::to_value(&info).unwrap_or(Value::Null),
                    "past_ttl": info.holder.as_ref().is_some_and(|holder| now_unix > holder.expires_at_unix),
                    "now_unix": now_unix,
                })),
            );
        }
        Ok(info) => checks.push(
            DoctorCheck::pass("lease.state", "runtime", "host lease is free")
                .with_details(serde_json::to_value(&info).unwrap_or(Value::Null)),
        ),
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "lease.state",
            "runtime",
            ErrorCode::HostIoError,
            format!(
                "{} ({})",
                error.message,
                inner.roots.host_lease_path().display()
            ),
            "inspect lease files and recover the daemon",
        )),
    }
    match inspect_runtime_locks(&inner.roots.runtime_root) {
        Ok(inspections) => {
            let stale_locks: Vec<RuntimeLockInspection> = inspections
                .into_iter()
                .filter(|lock| lock.stale || lock.problem.is_some())
                .collect();
            if stale_locks.is_empty() {
                checks.push(
                    DoctorCheck::pass(
                        "locks.state",
                        "runtime",
                        "stage and workspace locks are free",
                    )
                    .with_details(json!({"stale_locks": []})),
                );
            } else {
                let names: Vec<String> =
                    stale_locks.iter().map(|lock| lock.file.clone()).collect();
                checks.push(
                    DoctorCheck::fail_summary(
                        "locks.state",
                        "runtime",
                        ErrorCode::DaemonRecoveryRequired,
                        format!(
                            "{} stale lock file(s) without an active operation: {}",
                            stale_locks.len(),
                            names.join(", ")
                        ),
                        "Restore write access and retry the operation; staged reconciles stale locks in-process. Do not remove locks held by an active operation.",
                    )
                    .with_details(json!({"stale_locks": stale_locks})),
                );
            }
        }
        Err(error) => checks.push(
            DoctorCheck::fail_summary(
                "locks.state",
                "runtime",
                error.code,
                format!("runtime lock inspection failed: {}", error.message),
                "Restore read access to runtime locks and retry; do not remove locks held by an active operation.",
            )
            .with_details(json!({
                "root": inner.roots.runtime_root.display().to_string(),
            })),
        ),
    }
    match inner.events.validate_all().and_then(|()| {
        inner
            .events
            .read_after(None, &EventFilter::default(), Some(1), 200)
    }) {
        Ok(page) => {
            checks.push(DoctorCheck::pass(
                "events.parse",
                "events",
                format!(
                    "event log readable; retained floor {} last seq {}",
                    page.retained_from_seq,
                    inner.events.last_seq()
                ),
            ));
            checks.push(
                DoctorCheck::pass(
                    "events.retention",
                    "events",
                    format!(
                        "seq monotonic through {}; retained_from_seq={}",
                        inner.events.last_seq(),
                        page.retained_from_seq,
                    ),
                )
                .with_details(json!({
                    "last_seq": inner.events.last_seq(),
                    "retained_from_seq": page.retained_from_seq,
                })),
            );
        }
        Err(mut error) => {
            error.message = format!(
                "{} ({})",
                error.message,
                inner.roots.evidence_root.join("events.jsonl").display()
            );
            checks.push(DoctorCheck::fail_summary(
                "events.parse",
                "events",
                error.code,
                error.message.clone(),
                "inspect event log state and recover",
            ));
            checks.push(DoctorCheck::fail_summary(
                "events.retention",
                "events",
                error.code,
                format!(
                    "event retention floor could not be validated: {}",
                    error.message
                ),
                "inspect event log state and recover",
            ));
        }
    }
    let evidence_audit = evidence_ops::audit_evidence_tree(&inner.roots.evidence_root, deep);
    match &evidence_audit {
        Ok(audit) => {
            let mut problems = audit.invalid.clone();
            problems.extend(audit.symlinks.iter().cloned());
            problems.extend(audit.unreadable.iter().cloned());
            problems.sort();
            problems.dedup();
            if problems.is_empty() {
                checks.push(
                    DoctorCheck::pass(
                        "evidence.inventory",
                        "evidence",
                        format!(
                            "{} evidence bundle metadata record(s) readable",
                            audit.bundles
                        ),
                    )
                    .with_details(json!({
                        "bundles": audit.bundles,
                        "root": inner.roots.evidence_root.display().to_string(),
                    })),
                );
            } else {
                checks.push(
                    DoctorCheck::fail_summary(
                        "evidence.inventory",
                        "evidence",
                        ErrorCode::HarnessEvidenceIntegrityFailed,
                        format!(
                            "evidence metadata unreadable or invalid: {}",
                            problems.join("; ")
                        ),
                        "inspect evidence root permissions and restore affected bundles",
                    )
                    .with_details(json!({"paths": problems})),
                );
            }
            if !problems.is_empty() {
                checks.push(
                    DoctorCheck::fail_summary(
                        "evidence.integrity",
                        "evidence",
                        ErrorCode::HarnessEvidenceIntegrityFailed,
                        format!(
                            "evidence integrity could not be established for: {}",
                            problems.join("; ")
                        ),
                        "Restore corrupted/unreadable evidence from a trusted copy.",
                    )
                    .with_details(json!({"paths": problems, "deep": deep})),
                );
            } else if deep {
                checks.push(
                    DoctorCheck::pass(
                        "evidence.integrity",
                        "evidence",
                        format!(
                            "{} sealed evidence bundle(s) passed deep byte integrity verification",
                            audit.verified
                        ),
                    )
                    .with_details(json!({"bundles": audit.verified, "deep": true})),
                );
            } else {
                checks.push(
                    DoctorCheck::not_checked(
                        "evidence.integrity",
                        "evidence",
                        "byte-level evidence integrity not checked by default; run `stage evidence verify` or `stage doctor --deep`",
                    )
                    .with_details(json!({
                        "bundles": audit.bundles,
                        "deep": false,
                        "reason": "deferred_to_verify_or_deep",
                    })),
                );
            }
            let mut permission_problems = audit.unreadable.clone();
            permission_problems.extend(audit.symlinks.iter().cloned());
            if !permission_problems.is_empty() {
                checks.push(
                    DoctorCheck::fail_summary(
                        "evidence.permissions",
                        "evidence",
                        ErrorCode::HarnessEvidenceIntegrityFailed,
                        format!(
                            "evidence paths unreadable or not private: {}",
                            permission_problems.join("; ")
                        ),
                        "Set evidence directories to 0700 (or sealed 0500) and files to 0600 (or sealed 0400).",
                    )
                    .with_details(json!({"paths": permission_problems})),
                );
            } else if !audit.lax_permissions.is_empty() {
                checks.push(
                    DoctorCheck::fail_summary(
                        "evidence.permissions",
                        "evidence",
                        ErrorCode::HarnessEvidenceIntegrityFailed,
                        format!(
                            "evidence permissions are too broad: {}",
                            audit.lax_permissions.join(", ")
                        ),
                        "Set evidence directories to 0700 (or sealed 0500) and files to 0600 (or sealed 0400).",
                    )
                    .with_details(json!({"paths": audit.lax_permissions})),
                );
            } else {
                checks.push(DoctorCheck::pass(
                    "evidence.permissions",
                    "evidence",
                    "evidence paths are private and readable",
                ));
            }
        }
        Err(error) => {
            checks.push(DoctorCheck::fail_summary(
                "evidence.inventory",
                "evidence",
                error.code,
                error.message.clone(),
                "inspect evidence root permissions",
            ));
            checks.push(DoctorCheck::fail_summary(
                "evidence.integrity",
                "evidence",
                error.code,
                error.message.clone(),
                "inspect evidence root permissions",
            ));
            checks.push(DoctorCheck::fail_summary(
                "evidence.permissions",
                "evidence",
                error.code,
                error.message.clone(),
                "inspect evidence root permissions",
            ));
        }
    }
    match stage_platform::disk::free_bytes(&inner.roots.evidence_root) {
        Some(free) if free < 100 * 1024 * 1024 => checks.push(
            DoctorCheck::fail_summary(
                "evidence.free_space",
                "evidence",
                ErrorCode::HostDiskPressure,
                "critical free disk space below evidence root (<100 MiB)",
                "Free disk space before running tests or archiving evidence.",
            )
            .with_details(json!({"free_space_bucket": "critical", "threshold_mib": 100})),
        ),
        Some(free) if free < 1024 * 1024 * 1024 => checks.push(
            DoctorCheck::warn(
                "evidence.free_space",
                "evidence",
                Some(ErrorCode::HostDiskPressure),
                "low free disk space below evidence root (<1 GiB)",
                None,
            )
            .with_details(json!({"free_space_bucket": "low", "threshold_mib": 1024})),
        ),
        Some(_) => checks.push(
            DoctorCheck::pass(
                "evidence.free_space",
                "evidence",
                "sufficient free disk space below evidence root (>=1 GiB)",
            )
            .with_details(json!({"free_space_bucket": "ok", "threshold_mib": 1024})),
        ),
        None => checks.push(DoctorCheck::not_checked(
            "evidence.free_space",
            "evidence",
            "filesystem free-space probe unavailable",
        )),
    }
    match evidence_ops::stale_staging_dirs(
        &inner.roots.evidence_root,
        now_unix,
        inner.config.stale_staging_secs,
    ) {
        Ok(staging) => {
            let stale_count = staging
                .iter()
                .filter(|item| item.get("stale").and_then(Value::as_bool) == Some(true))
                .count();
            if stale_count > 0 {
                checks.push(
                    DoctorCheck::fail_summary(
                        "evidence.staging",
                        "evidence",
                        ErrorCode::DaemonStateStale,
                        format!("{stale_count} stale staging run(s) require crash recovery"),
                        "Start or restart staged so stale staging is recovered as incomplete evidence.",
                    )
                    .with_details(json!({"staging": staging})),
                );
            } else {
                checks.push(
                    DoctorCheck::pass(
                        "evidence.staging",
                        "evidence",
                        if staging.is_empty() {
                            "no staging entries present"
                        } else {
                            "staging entries are fresh and owned"
                        },
                    )
                    .with_details(json!({"staging": staging})),
                );
            }
        }
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "evidence.staging",
            "evidence",
            error.code,
            error.message,
            "inspect staging directory permissions",
        )),
    }
    match evidence_ops::pending_cleanup_markers(&inner.roots.evidence_root) {
        Ok(markers) if markers.is_empty() => checks.push(
            DoctorCheck::pass("evidence.cleanup", "evidence", "no pending cleanup markers")
                .with_details(json!({"pending_cleanup_markers": 0})),
        ),
        Ok(markers) => checks.push(
            DoctorCheck::fail_summary(
                "evidence.cleanup",
                "evidence",
                ErrorCode::CleanupIncomplete,
                format!("{} pending cleanup marker(s) present", markers.len()),
                "Run `stage recover` and verify residual state before starting new work.",
            )
            .with_details(json!({
                "pending_cleanup_markers": markers.len(),
                "markers": markers,
            })),
        ),
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "evidence.cleanup",
            "evidence",
            error.code,
            error.message,
            "inspect pending-cleanup directory permissions",
        )),
    }
    match inner.daemon_log.tail(50) {
        Ok(lines) => checks.push(
            DoctorCheck::pass(
                "daemon.logs",
                "daemon",
                format!("daemon log readable ({} recent line(s))", lines.len()),
            )
            .with_details(json!({"path": "logs/daemon.ndjson", "lines": lines.len()})),
        ),
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "daemon.logs",
            "daemon",
            error.code,
            error.message,
            "inspect daemon log permissions",
        )),
    }
    checks.push(DoctorCheck::pass(
        "daemon.socket",
        "daemon",
        "daemon control socket served this request",
    ));
    let modes = modes_report_value(inner);
    let available = modes
        .get("available_modes")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or(0);
    if available > 0 {
        checks.push(DoctorCheck::pass(
            "modes.probe",
            "mode",
            format!("{available} mode(s) available from observed platform facts"),
        ));
        checks.push(
            DoctorCheck::pass(
                "mode.capabilities",
                "mode",
                format!("{available} mode(s) reported observed capability results"),
            )
            .with_details(json!({"modes": modes.get("modes")})),
        );
    } else {
        checks.push(DoctorCheck::fail_summary(
            "modes.probe",
            "mode",
            ErrorCode::CapabilityModeUnavailable,
            "no mode backend is available",
            "verify the selected platform backend",
        ));
        checks.push(DoctorCheck::fail_summary(
            "mode.capabilities",
            "mode",
            ErrorCode::CapabilityModeUnavailable,
            "no mode capability results are available",
            "verify the selected platform backend",
        ));
    }
    let recovery = inner
        .recovery_summary
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let recovered_count = recovery
        .get("recovered_operations")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or(0);
    match pending_recovery_snapshot(inner) {
        Ok(pending) if pending.is_empty() => checks.push(
            DoctorCheck::pass(
                "recovery.state",
                "runtime",
                format!(
                    "daemon restart recovery reconciled {recovered_count} operations; no pending recovery operations"
                ),
            )
            .with_details(json!({"pending_operations": [], "recovery_required": false})),
        ),
        Ok(pending) => {
            let summary = pending
                .iter()
                .map(|item| format!("{} on stage {}", item.op_id, item.stage))
                .collect::<Vec<_>>()
                .join(", ");
            checks.push(
                DoctorCheck::fail(
                    "recovery.state",
                    "runtime",
                    ErrorCode::DaemonRecoveryRequired,
                    format!(
                        "{} pending recovery operation(s): {summary}",
                        pending.len()
                    ),
                    Remediation::for_code(
                        ErrorCode::DaemonRecoveryRequired,
                        "Restore write access for the failing boundary, then retry an operation or run recovery; staged reconciles pending operations in-process before admitting new work.",
                    ),
                )
                .with_details(json!({
                    "pending_operations": pending,
                    "recovery_required": true,
                })),
            );
        }
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "recovery.state",
            "runtime",
            error.code,
            format!(
                "{} ({})",
                error.message,
                inner.roots.journal_path().display()
            ),
            "inspect journal state and restore write access before retrying",
        )),
    }
    checks.push(
        DoctorCheck::pass(
            "daemon.health",
            "daemon",
            format!(
                "daemon healthy enough to answer; protocol={PROTOCOL_VERSION} uptime={}s last_seq={}",
                now_unix.saturating_sub(inner.started_at_unix),
                inner.events.last_seq()
            ),
        )
        .with_details(json!({
            "protocol_version": PROTOCOL_VERSION,
            "started_at_unix": inner.started_at_unix,
            "last_event_seq": inner.events.last_seq(),
            "deep": deep,
        })),
    );
    for (id, category, message) in [
        (
            "sip.posture",
            "mode",
            "SIP posture probe requires live macOS host facts",
        ),
        (
            "guard.restore",
            "security",
            "restore-guard state probe requires the macOS Stage guard",
        ),
        (
            "display.probe",
            "display",
            "display/panel probe requires the macOS host display",
        ),
        (
            "identity.signing",
            "identity",
            "local self-signed signing identity probe requires macOS keychain access",
        ),
        (
            "tcc.grants",
            "tcc",
            "TCC grant state probe requires the macOS stage session",
        ),
        (
            "helper.install",
            "helper",
            "stage-helper install/signature probe requires the macOS helper boundary",
        ),
        (
            "bare.sip_posture",
            "mode",
            "Bare SIP posture validation not checked without macOS host facts",
        ),
        (
            "bare.login_quorum",
            "mode",
            "protected login-quorum profile validation requires the macOS login session",
        ),
        (
            "protected.label_catalog",
            "security",
            "protected-label catalog validation requires the macOS host policy catalog",
        ),
    ] {
        checks.push(DoctorCheck::not_checked(id, category, message));
    }
    match evidence_ops::latest_failed_runs(&inner.roots.evidence_root, 10) {
        Ok(failed_runs) if failed_runs.is_empty() => checks.push(DoctorCheck::pass(
            "runs.recent_failed",
            "runs",
            "no recent failed/error/incomplete runs",
        )),
        Ok(failed_runs) => checks.push(
            DoctorCheck::warn(
                "runs.recent_failed",
                "runs",
                Some(ErrorCode::TestAssertionFailed),
                format!(
                    "{} recent failed/error/incomplete run(s)",
                    failed_runs.len()
                ),
                None,
            )
            .with_details(json!({"runs": failed_runs})),
        ),
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "runs.recent_failed",
            "runs",
            error.code,
            error.message,
            "inspect evidence metadata readability",
        )),
    }
    let mut fixes = Vec::new();
    if fix {
        match evidence_ops::safe_user_scope_fixes(&inner.roots.evidence_root, now_unix) {
            Ok(applied) => {
                fixes = applied.clone();
                checks.push(
                    DoctorCheck::pass(
                        "fix.apply",
                        "fix",
                        format!("{} safe user-scope repair(s) applied", applied.len()),
                    )
                    .with_details(json!({"fixes": applied})),
                );
            }
            Err(error) => checks.push(DoctorCheck::fail_summary(
                "fix.apply",
                "fix",
                error.code,
                error.message,
                "inspect evidence root permissions and retry `stage doctor --fix`",
            )),
        }
    }
    // Compatibility aliases matching the local CLI doctor check ids.
    for (from, to) in [("lease.state", "lease"), ("events.parse", "events")] {
        if let Some(mut check) = checks.iter().find(|check| check.id == from).cloned() {
            check.id = to.to_owned();
            checks.push(check);
        }
    }
    if let Some(mut check) = checks
        .iter()
        .find(|check| check.id == "evidence.integrity")
        .cloned()
    {
        check.id = String::from("evidence");
        check.category = String::from("evidence");
        checks.push(check);
    }
    checks.push(
        DoctorCheck::pass(
            "modes.contract",
            "mode",
            "closed mode contract and capability catalog evaluated",
        )
        .with_details(json!({
            "capability_catalog_version": stage_core::mode::CAPABILITY_CATALOG_VERSION,
            "modes": modes.get("modes"),
        })),
    );
    match stage_platform::config::load(None) {
        Ok(cfg) => {
            match stage_core::registry::list_stages(
                &stage_core::registry::registry_path(&cfg),
                true,
            ) {
                Ok(stages) => match stage_core::registry::check_concurrency_budget(
                    &stage_core::registry::registry_path(&cfg),
                    16,
                ) {
                    Ok(budget) => {
                        let count = stages.len();
                        if budget.ok {
                            checks.push(
                                DoctorCheck::pass(
                                    "stages",
                                    "registry",
                                    "stages registry is within budget",
                                )
                                .with_details(json!({"count": count, "budget": budget})),
                            );
                        } else {
                            checks.push(
                                DoctorCheck::fail_summary(
                                    "stages",
                                    "registry",
                                    ErrorCode::HostDiskPressure,
                                    "stages registry exceeds the 16 GB concurrency budget",
                                    "Stop idle running stages or reduce profile resource budgets.",
                                )
                                .with_details(json!({"count": count, "budget": budget})),
                            );
                        }
                    }
                    Err(error) => {
                        let error = stage_core::error::from_legacy_error(&error);
                        checks.push(DoctorCheck::fail_summary(
                            "stages",
                            "registry",
                            error.code,
                            "stages registry budget could not be computed",
                            "Inspect the stages registry for malformed records.",
                        ))
                    }
                },
                Err(error) => {
                    let error = stage_core::error::from_legacy_error(&error);
                    checks.push(DoctorCheck::fail_summary(
                        "stages",
                        "registry",
                        error.code,
                        "stages registry could not be read",
                        "Inspect the stages registry file for malformed JSON.",
                    ))
                }
            }
            let approval_path = stage_core::approvals::approvals_path(&cfg);
            match stage_core::approvals::list_requests(&approval_path, None, None, now_unix) {
                Ok(requests) => checks.push(
                    DoctorCheck::pass("approvals", "approvals", "approvals queue readable")
                        .with_details(json!({"total": requests.len()})),
                ),
                Err(error) => {
                    let error = stage_core::error::from_legacy_error(&error);
                    checks.push(DoctorCheck::fail_summary(
                        "approvals",
                        "approvals",
                        error.code,
                        "approvals queue could not be read",
                        "Inspect the approvals queue file for malformed JSON.",
                    ))
                }
            }
            if cfg.shadow.enabled {
                checks.push(
                    DoctorCheck::warn(
                        "shadow",
                        "shadow",
                        None,
                        "shadow.enabled is true (opt-in; requires per-run consent)",
                        None,
                    )
                    .with_details(json!({"enabled": true})),
                );
            } else {
                checks.push(
                    DoctorCheck::pass("shadow", "shadow", "shadow.enabled is false (safe default)")
                        .with_details(json!({"enabled": false})),
                );
            }
        }
        Err(_) => {
            checks.push(DoctorCheck::not_checked(
                "stages",
                "registry",
                "legacy stage registry config not present",
            ));
            checks.push(DoctorCheck::not_checked(
                "approvals",
                "approvals",
                "legacy approvals queue config not present",
            ));
            checks.push(DoctorCheck::not_checked(
                "shadow",
                "shadow",
                "shadow config not present",
            ));
        }
    }
    let report = DoctorReport::new(offline, mode, checks);
    let mut value = report.to_value();
    if let Some(object) = value.as_object_mut() {
        if !fixes.is_empty() {
            object.insert(String::from("fixes"), json!(fixes));
        }
        object.insert(String::from("deep"), json!(deep));
    }
    let bundle_param = if operation == "doctor.bundle" {
        request
            .params
            .get("bundle")
            .and_then(Value::as_str)
            .map(str::to_owned)
    } else {
        None
    };
    if operation == "doctor.bundle" && bundle_param.is_none() {
        return Err(request_error(
            ErrorCode::RequestInvalid,
            "doctor.bundle requires bundle path",
        ));
    }
    if let Some(out) = bundle_param {
        let bundle = write_doctor_bundle(inner, &value, &out, now_unix)?;
        if let Some(object) = value.as_object_mut() {
            object.insert(String::from("bundle"), bundle);
        }
    }
    let failing = report.failing_errors(inner.clock.now_unix_ms());
    if failing.is_empty() {
        Ok(inner.success_envelope(operation, request, None, value))
    } else {
        Ok(inner.failure_envelope(operation, request, None, failing, None, None, Some(value)))
    }
}
