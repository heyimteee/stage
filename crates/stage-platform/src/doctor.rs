//! Shared doctor check builders used by both the offline CLI and the daemon.

use crate::disk;
use crate::evidence_ops::{self, EvidenceAudit};
use serde_json::{json, Value};
use stage_core::doctor::DoctorCheck;
use stage_core::error::{ErrorCode, Remediation, RemediationStep, StageError};
use stage_core::stagefile::{LockStatus, Plan, PlanOutcome, StagefileError};
use stage_core::Config;
use std::path::Path;

pub fn lockfile_check(plan: &Plan) -> DoctorCheck {
    match plan.lock.status {
        LockStatus::Current => DoctorCheck::pass(
            "lockfile",
            "lockfile",
            "Stagefile.lock matches the manifest, files and plan hash",
        )
        .with_details(json!({
            "status": "current",
            "plan_hash": plan.plan_hash,
            "lockfile_sha256": plan.lock.sha256,
        })),
        LockStatus::Missing => DoctorCheck::warn_summary(
            "lockfile",
            "lockfile",
            Some(ErrorCode::ConfigLockMissing),
            "Stagefile.lock is missing; plan has not been pinned",
            Some("Run `stage lock` to pin manifest/file hashes and plan_hash."),
        ),
        LockStatus::Stale => DoctorCheck::fail_summary(
            "lockfile",
            "lockfile",
            ErrorCode::ConfigPlanStale,
            "Stagefile.lock is stale relative to the Stagefile or inputs",
            "Re-plan and run `stage lock` before running tests.",
        ),
    }
}

pub fn lockfile_plan_failure(error: &StagefileError) -> DoctorCheck {
    let code = error
        .errors
        .first()
        .map(|item| item.code)
        .unwrap_or(ErrorCode::ConfigStagefileInvalid);
    let detail = error
        .errors
        .iter()
        .map(|item| item.message.clone())
        .collect::<Vec<_>>()
        .join("; ");
    lockfile_failure_check(
        code,
        format!("plan could not be built for lockfile verification: {detail}"),
        json!({"errors": error.errors}),
    )
}

pub fn lockfile_failure_check(code: ErrorCode, message: String, details: Value) -> DoctorCheck {
    DoctorCheck::fail_summary(
        "lockfile",
        "lockfile",
        code,
        message,
        "Restore read access to project inputs and re-run `stage doctor --json`.",
    )
    .with_details(details)
}

pub fn lockfile_outcome_check(outcome: &PlanOutcome) -> DoctorCheck {
    lockfile_check(&outcome.plan)
}

fn legacy_evidence_inventory_from(
    audit: &Result<EvidenceAudit, StageError>,
    evidence_root: &Path,
) -> DoctorCheck {
    match audit {
        Ok(audit) => {
            let mut problems = audit.invalid.clone();
            problems.extend(audit.symlinks.iter().cloned());
            problems.extend(audit.unreadable.iter().cloned());
            if problems.is_empty() {
                DoctorCheck::pass(
                    "evidence",
                    "evidence",
                    format!(
                        "evidence inventory readable ({} bundles metadata scanned)",
                        audit.bundles
                    ),
                )
                .with_details(json!({
                    "total": audit.bundles,
                    "twin": audit.twin,
                    "shadow": audit.shadow,
                    "bare": audit.bare,
                    "composite": audit.composite,
                    "bundles": audit.bundles,
                    "root": evidence_root.display().to_string(),
                }))
            } else {
                DoctorCheck::fail_summary(
                    "evidence",
                    "evidence",
                    ErrorCode::HarnessEvidenceIntegrityFailed,
                    format!(
                        "evidence metadata unreadable or invalid: {}",
                        problems.join("; ")
                    ),
                    "Inspect the evidence directory permissions and malformed entries.",
                )
                .with_details(json!({"paths": problems}))
            }
        }
        Err(error) => DoctorCheck::fail_summary(
            "evidence",
            "evidence",
            error.code,
            error.message.clone(),
            "Inspect the evidence directory permissions and malformed entries.",
        ),
    }
}

pub fn legacy_evidence_inventory_check(evidence_root: &Path) -> DoctorCheck {
    let audit = evidence_ops::audit_evidence_tree(evidence_root, false);
    legacy_evidence_inventory_from(&audit, evidence_root)
}

fn evidence_inventory_from(
    audit: &Result<EvidenceAudit, StageError>,
    evidence_root: &Path,
) -> DoctorCheck {
    match audit {
        Ok(audit) => {
            let mut problems = audit.invalid.clone();
            problems.extend(audit.symlinks.iter().cloned());
            problems.extend(audit.unreadable.iter().cloned());
            problems.sort();
            problems.dedup();
            if problems.is_empty() {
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
                    "root": evidence_root.display().to_string(),
                }))
            } else {
                DoctorCheck::fail_summary(
                    "evidence.inventory",
                    "evidence",
                    ErrorCode::HarnessEvidenceIntegrityFailed,
                    format!(
                        "evidence metadata unreadable or invalid: {}",
                        problems.join("; ")
                    ),
                    "Inspect the evidence root permissions and restore affected bundles",
                )
                .with_details(json!({"paths": problems}))
            }
        }
        Err(error) => DoctorCheck::fail_summary(
            "evidence.inventory",
            "evidence",
            error.code,
            error.message.clone(),
            "Inspect the evidence root permissions",
        ),
    }
}

fn evidence_integrity_permissions_from(
    audit: &Result<EvidenceAudit, StageError>,
    deep: bool,
) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    match audit {
        Ok(audit) => {
            let mut problems = audit.invalid.clone();
            problems.extend(audit.symlinks.iter().cloned());
            problems.extend(audit.unreadable.iter().cloned());
            problems.sort();
            problems.dedup();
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
                "evidence.integrity",
                "evidence",
                error.code,
                error.message.clone(),
                "Inspect the evidence root permissions and malformed entries.",
            ));
            checks.push(DoctorCheck::fail_summary(
                "evidence.permissions",
                "evidence",
                error.code,
                error.message.clone(),
                "Inspect the evidence root permissions and malformed entries.",
            ));
        }
    }
    checks
}

pub fn evidence_integrity_permissions_checks(evidence_root: &Path, deep: bool) -> Vec<DoctorCheck> {
    let audit = evidence_ops::audit_evidence_tree(evidence_root, deep);
    evidence_integrity_permissions_from(&audit, deep)
}

pub fn evidence_audit_checks(evidence_root: &Path, deep: bool) -> Vec<DoctorCheck> {
    let audit = evidence_ops::audit_evidence_tree(evidence_root, deep);
    let mut checks = vec![evidence_inventory_from(&audit, evidence_root)];
    checks.extend(evidence_integrity_permissions_from(&audit, deep));
    checks
}

pub fn evidence_free_space_check(evidence_root: &Path) -> DoctorCheck {
    match disk::free_bytes(evidence_root) {
        Some(free) if free < 100 * 1024 * 1024 => DoctorCheck::fail_summary(
            "evidence.free_space",
            "evidence",
            ErrorCode::HostDiskPressure,
            "critical free disk space below evidence root (<100 MiB)",
            "Free disk space before running tests or archiving evidence.",
        )
        .with_details(json!({"free_space_bucket": "critical", "threshold_mib": 100})),
        Some(free) if free < 1024 * 1024 * 1024 => DoctorCheck::warn(
            "evidence.free_space",
            "evidence",
            Some(ErrorCode::HostDiskPressure),
            "low free disk space below evidence root (<1 GiB)",
            None,
        )
        .with_details(json!({"free_space_bucket": "low", "threshold_mib": 1024})),
        Some(_) => DoctorCheck::pass(
            "evidence.free_space",
            "evidence",
            "sufficient free disk space below evidence root (>=1 GiB)",
        )
        .with_details(json!({"free_space_bucket": "ok", "threshold_mib": 1024})),
        None => DoctorCheck::not_checked(
            "evidence.free_space",
            "evidence",
            "filesystem free-space probe unavailable",
        ),
    }
}

pub fn evidence_staging_check(evidence_root: &Path, now_unix: u64, grace_secs: u64) -> DoctorCheck {
    match evidence_ops::stale_staging_dirs(evidence_root, now_unix, grace_secs) {
        Ok(staging) => {
            let stale_count = staging
                .iter()
                .filter(|item| item.get("stale").and_then(Value::as_bool) == Some(true))
                .count();
            if stale_count > 0 {
                DoctorCheck::fail_summary(
                    "evidence.staging",
                    "evidence",
                    ErrorCode::DaemonStateStale,
                    format!("{stale_count} stale staging run(s) require crash recovery"),
                    "Start or restart staged so stale staging is recovered as incomplete evidence.",
                )
                .with_details(json!({"staging": staging}))
            } else {
                DoctorCheck::pass(
                    "evidence.staging",
                    "evidence",
                    if staging.is_empty() {
                        "no staging entries present"
                    } else {
                        "staging entries are fresh and owned"
                    },
                )
                .with_details(json!({"staging": staging}))
            }
        }
        Err(error) => DoctorCheck::fail_summary(
            "evidence.staging",
            "evidence",
            error.code,
            error.message.clone(),
            "inspect staging directory permissions",
        ),
    }
}

pub fn evidence_cleanup_check(evidence_root: &Path) -> DoctorCheck {
    match evidence_ops::pending_cleanup_markers(evidence_root) {
        Ok(markers) if markers.is_empty() => {
            DoctorCheck::pass("evidence.cleanup", "evidence", "no pending cleanup markers")
                .with_details(json!({"pending_cleanup_markers": 0}))
        }
        Ok(markers) => DoctorCheck::fail(
            "evidence.cleanup",
            "evidence",
            ErrorCode::CleanupIncomplete,
            format!("{} pending cleanup marker(s) present", markers.len()),
            Remediation::for_code(
                ErrorCode::CleanupIncomplete,
                "Run `stage recover` and verify residual state before starting new work.",
            )
            .step(RemediationStep::stage_command(
                "recover",
                &["stage", "recover"],
            )),
        )
        .with_details(json!({
            "pending_cleanup_markers": markers.len(),
            "markers": markers,
        })),
        Err(error) => DoctorCheck::fail_summary(
            "evidence.cleanup",
            "evidence",
            error.code,
            error.message.clone(),
            "inspect pending-cleanup directory permissions",
        ),
    }
}

pub fn recent_failed_runs_check(evidence_root: &Path) -> DoctorCheck {
    match evidence_ops::latest_failed_runs(evidence_root, 10) {
        Ok(failed_runs) if failed_runs.is_empty() => DoctorCheck::pass(
            "runs.recent_failed",
            "runs",
            "no recent failed/error/incomplete runs",
        ),
        Ok(failed_runs) => DoctorCheck::warn(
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
        Err(error) => DoctorCheck::fail_summary(
            "runs.recent_failed",
            "runs",
            error.code,
            error.message.clone(),
            "Inspect evidence metadata readability.",
        ),
    }
}

pub fn daemon_logs_check(tail: Result<Vec<Value>, StageError>, path_exists: bool) -> DoctorCheck {
    match tail {
        Ok(lines) if path_exists => DoctorCheck::pass(
            "daemon.logs",
            "daemon",
            format!("daemon log readable ({} recent line(s))", lines.len()),
        )
        .with_details(json!({"path": "logs/daemon.ndjson", "lines": lines.len()})),
        Ok(_) => {
            DoctorCheck::not_checked("daemon.logs", "daemon", "no daemon log file present yet")
        }
        Err(error) => DoctorCheck::fail_summary(
            "daemon.logs",
            "daemon",
            error.code,
            error.message.clone(),
            "Inspect the daemon log permissions.",
        ),
    }
}

pub fn shadow_check(cfg: &Config) -> DoctorCheck {
    let shadow_enabled = cfg.shadow.enabled;
    let details = json!({
        "enabled": shadow_enabled,
        "default_off_safe": !shadow_enabled,
    });
    if shadow_enabled {
        DoctorCheck::warn_summary(
            "shadow",
            "shadow",
            None,
            "shadow.enabled is true (opt-in; requires per-run consent)",
            None,
        )
        .with_details(details)
    } else {
        DoctorCheck::pass("shadow", "shadow", "shadow.enabled is false (safe default)")
            .with_details(details)
    }
}

pub fn stages_registry_check(cfg: &Config) -> DoctorCheck {
    let registry = stage_core::registry::registry_path(cfg);
    match stage_core::registry::list_stages(&registry, true) {
        Ok(stages) => {
            let destroyed = stages
                .iter()
                .filter(|stage| stage.state == stage_core::registry::StageLifecycleState::Destroyed)
                .count();
            match stage_core::registry::check_concurrency_budget(&registry, 16) {
                Ok(budget) => {
                    let details = json!({
                        "path": "registry",
                        "count": stages.len(),
                        "destroyed": destroyed,
                        "running": stages.iter().filter(|stage| stage.state == stage_core::registry::StageLifecycleState::Running).count(),
                        "concurrency_budget_16gb": budget,
                    });
                    if budget.ok {
                        DoctorCheck::pass("stages", "registry", "stages registry is within budget")
                            .with_details(details)
                    } else {
                        DoctorCheck::fail_summary(
                            "stages",
                            "registry",
                            ErrorCode::HostDiskPressure,
                            "stages registry exceeds the 16 GB concurrency budget",
                            "Stop idle running stages or reduce profile resource budgets.",
                        )
                        .with_details(details)
                    }
                }
                Err(error) => DoctorCheck::fail_summary(
                    "stages",
                    "registry",
                    stage_core::error::from_legacy_error(&error).code,
                    format!(
                        "stages registry budget could not be computed for {}: {error}",
                        registry.display()
                    ),
                    "Inspect the stages registry for malformed records.",
                ),
            }
        }
        Err(error) => DoctorCheck::fail_summary(
            "stages",
            "registry",
            stage_core::error::from_legacy_error(&error).code,
            format!(
                "stages registry {} could not be read: {error}",
                registry.display()
            ),
            "Inspect the stages registry file for malformed JSON.",
        ),
    }
}

pub fn approvals_queue_check(cfg: &Config, now_unix: u64) -> DoctorCheck {
    let approvals_dir = stage_core::approvals::approvals_path(cfg);
    match stage_core::approvals::list_requests(&approvals_dir, None, None, now_unix) {
        Ok(requests) => {
            let pending = requests
                .iter()
                .filter(|request| request.status == stage_core::approvals::ApprovalStatus::Pending)
                .count();
            let expired = requests
                .iter()
                .filter(|request| request.status == stage_core::approvals::ApprovalStatus::Expired)
                .count();
            DoctorCheck::pass("approvals", "approvals", "approvals queue readable").with_details(
                json!({
                    "pending": pending,
                    "expired": expired,
                    "total": requests.len(),
                }),
            )
        }
        Err(error) => DoctorCheck::fail_summary(
            "approvals",
            "approvals",
            stage_core::error::from_legacy_error(&error).code,
            format!(
                "approvals queue {} could not be read: {error}",
                approvals_dir.display()
            ),
            "Inspect the approvals queue file for malformed JSON.",
        ),
    }
}

pub fn platform_probe_not_checked_checks() -> Vec<DoctorCheck> {
    [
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
            "protected.label_catalog",
            "security",
            "protected-label catalog validation requires the macOS host policy catalog",
        ),
    ]
    .into_iter()
    .map(|(id, category, message)| DoctorCheck::not_checked(id, category, message))
    .collect()
}

pub fn fix_apply_check(evidence_root: &Path, now_unix: u64) -> (Vec<Value>, DoctorCheck) {
    match evidence_ops::safe_user_scope_fixes(evidence_root, now_unix) {
        Ok(applied) => {
            let check = DoctorCheck::pass(
                "fix.apply",
                "fix",
                format!("{} safe user-scope repair(s) applied", applied.len()),
            )
            .with_details(json!({"fixes": applied}));
            (applied, check)
        }
        Err(error) => (
            Vec::new(),
            DoctorCheck::fail_summary(
                "fix.apply",
                "fix",
                error.code,
                error.message.clone(),
                "Inspect evidence root permissions and retry `stage doctor --fix`.",
            ),
        ),
    }
}

/// Shared `locks.state` check. `inspections` are serialized runtime lock inspections
/// (`file`, `stale`, `problem`); an inspection error is a failure, never a pass.
pub fn runtime_locks_check(
    runtime_root: &Path,
    inspections: Result<Vec<Value>, StageError>,
) -> DoctorCheck {
    match inspections {
        Ok(inspections) => {
            let stale: Vec<Value> = inspections
                .into_iter()
                .filter(|lock| {
                    lock.get("stale").and_then(Value::as_bool) != Some(false)
                        || lock.get("problem").is_some_and(|problem| !problem.is_null())
                })
                .collect();
            if stale.is_empty() {
                DoctorCheck::pass(
                    "locks.state",
                    "runtime",
                    "stage and workspace locks are free",
                )
                .with_details(json!({"stale_locks": []}))
            } else {
                let names: Vec<&str> = stale
                    .iter()
                    .map(|lock| lock.get("file").and_then(Value::as_str).unwrap_or("<unnamed>"))
                    .collect();
                DoctorCheck::fail_summary(
                    "locks.state",
                    "runtime",
                    ErrorCode::DaemonRecoveryRequired,
                    format!(
                        "{} stale lock file(s) without an active operation: {}",
                        stale.len(),
                        names.join(", ")
                    ),
                    "Restore write access and retry the operation; staged reconciles stale locks in-process. Do not remove locks held by an active operation.",
                )
                .with_details(json!({"stale_locks": stale}))
            }
        }
        Err(error) => DoctorCheck::fail_summary(
            "locks.state",
            "runtime",
            error.code,
            format!("runtime lock inspection failed: {}", error.message),
            "Restore read access to runtime locks and retry; do not remove locks held by an active operation.",
        )
        .with_details(json!({"root": runtime_root.display().to_string()})),
    }
}
