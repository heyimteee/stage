use crate::*;
use std::os::unix::fs::FileTypeExt;

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_doctor(
    cli: &Cli,
    config_path: Option<&Path>,
    offline: bool,
    online: bool,
    deep: bool,
    mode_arg: Option<&str>,
    bundle_out: Option<&Path>,
    fix: bool,
) -> Result<i32> {
    let offline = offline && !online;
    let parsed_mode = match mode_arg {
        Some(text) => match parse_mode_arg(text, "/mode") {
            Ok(mode) => Some(mode),
            Err(error) => {
                let envelope = stagefile_failure_envelope("stage.doctor", None, error);
                return Ok(print_envelope(cli, &envelope, |_| String::new()));
            }
        },
        None => None,
    };
    let mut checks = vec![
        DoctorCheck::pass(
            "contract.error_catalog",
            "contract",
            format!(
                "closed catalog entries={}",
                stage_core::error::ERROR_CATALOG.len()
            ),
        ),
        DoctorCheck::pass(
            "contract.capability_catalog",
            "contract",
            format!(
                "catalog version={} capabilities={}",
                mode_contract::CAPABILITY_CATALOG_VERSION,
                CapabilityId::ALL.len()
            ),
        ),
    ];

    let config_file = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(stage_platform::config::default_path);
    let mut loaded_config: Option<Config> = None;
    match std::fs::symlink_metadata(&config_file) {
        Ok(meta) if meta.is_file() => match stage_platform::config::load(Some(&config_file)) {
            Ok(config) => {
                checks.push(DoctorCheck::pass(
                    "config",
                    "config",
                    "host config is valid",
                ));
                loaded_config = Some(config);
            }
            Err(error) => checks.push(
                DoctorCheck::fail_summary(
                    "config",
                    "config",
                    ErrorCode::ConfigInvalidToml,
                    format!(
                        "host config {} could not be read or parsed: {error}",
                        config_file.display()
                    ),
                    "Fix the user-scope config.toml, then re-run `stage doctor --json`.",
                )
                .with_details(json!({"path": config_file.display().to_string()})),
            ),
        },
        Ok(_) => checks.push(
            DoctorCheck::fail_summary(
                "config",
                "config",
                ErrorCode::ConfigInvalidToml,
                format!(
                    "host config path {} is not a regular file",
                    config_file.display()
                ),
                "Fix the user-scope config.toml path, then re-run `stage doctor --json`.",
            )
            .with_details(json!({"path": config_file.display().to_string()})),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if config_path.is_some() {
                checks.push(
                    DoctorCheck::fail_summary(
                        "config",
                        "config",
                        ErrorCode::ConfigInvalidToml,
                        format!(
                            "explicit host config file {} was not found",
                            config_file.display()
                        ),
                        "Pass an existing --config path or omit the flag to use the default host config.",
                    )
                    .with_details(json!({"path": config_file.display().to_string()})),
                );
            } else {
                checks.push(DoctorCheck::warn_summary(
                    "config",
                    "config",
                    Some(ErrorCode::ConfigNotInitialized),
                    "host config not initialized; built-in safe defaults apply",
                    Some("Run `stage setup` when host runtime configuration is needed."),
                ));
            }
        }
        Err(error) => checks.push(
            DoctorCheck::fail_summary(
                "config",
                "config",
                ErrorCode::ConfigInvalidToml,
                format!(
                    "host config {} could not be inspected: {error}",
                    config_file.display()
                ),
                "Inspect the config file permissions, then re-run `stage doctor --json`.",
            )
            .with_details(json!({"path": config_file.display().to_string()})),
        ),
    }

    match discover_manifest(None) {
        Err(error) => {
            let code = error
                .errors
                .first()
                .map(|error| error.code)
                .unwrap_or(ErrorCode::ConfigManifestNotFound);
            if code == ErrorCode::ConfigManifestNotFound {
                checks.push(DoctorCheck::not_run(
                    "stagefile",
                    "stagefile",
                    "no Stagefile discovered in the current tree",
                ));
            } else {
                let detail = error
                    .errors
                    .first()
                    .map(|item| item.message.clone())
                    .unwrap_or_else(|| String::from("Stagefile discovery or validation failed"));
                checks.push(
                    DoctorCheck::fail_summary(
                        "stagefile",
                        "stagefile",
                        code,
                        format!("Stagefile discovery or validation failed: {detail}"),
                        "Run `stage validate --json` for sorted field diagnostics.",
                    )
                    .with_details(json!({"errors": error.errors})),
                );
            }
        }
        Ok(discovered) => match stage_project::load_discovered(discovered) {
            Ok(loaded) => checks.push(DoctorCheck::pass(
                "stagefile",
                "stagefile",
                format!(
                    "Stagefile valid: name={} tests={} manifest_sha256={}",
                    loaded.manifest.name,
                    loaded.manifest.tests.len(),
                    loaded.manifest_sha256
                ),
            )),
            Err(error) => {
                let code = error
                    .errors
                    .first()
                    .map(|error| error.code)
                    .unwrap_or(ErrorCode::ConfigManifestSchemaInvalid);
                let detail = error
                    .errors
                    .first()
                    .map(|item| item.message.clone())
                    .unwrap_or_else(|| String::from("Stagefile is invalid"));
                checks.push(
                    DoctorCheck::fail_summary(
                        "stagefile",
                        "stagefile",
                        code,
                        format!(
                            "Stagefile has {} diagnostic(s): {detail}",
                            error.errors.len()
                        ),
                        "Run `stage validate --json` for sorted field diagnostics.",
                    )
                    .with_details(json!({"errors": error.errors})),
                );
            }
        },
    }

    let probe_facts = sip::probe_host_facts();
    let modes_report = mode_contract::modes_report_with(
        &probe_facts,
        discovered_app_cooperation(),
        mode_contract::ObservationPolicy::Real,
    );
    if let Some(mode) = parsed_mode {
        if let Some(entry) = modes_report.modes.iter().find(|entry| entry.id == mode) {
            match entry.status {
                mode_contract::ProbeState::Available => checks.push(
                    DoctorCheck::pass(
                        &format!("mode.{mode}"),
                        "mode",
                        format!("mode {mode} is available"),
                    )
                    .with_details(serde_json::json!({
                        "mode": mode,
                        "status": entry.status.as_str(),
                        "available": entry.available,
                        "capabilities": entry.capabilities,
                    })),
                ),
                mode_contract::ProbeState::Unavailable => {
                    let code = entry
                        .reason_code
                        .unwrap_or(ErrorCode::CapabilityModeUnavailable);
                    let remediation = entry.remediation.clone().unwrap_or_else(|| {
                        Remediation::for_code(
                            code,
                            format!("Resolve why mode {mode} is unavailable."),
                        )
                    });
                    checks.push(
                        DoctorCheck::fail(
                            &format!("mode.{mode}"),
                            "mode",
                            code,
                            entry
                                .reason
                                .clone()
                                .unwrap_or_else(|| format!("mode {mode} is unavailable")),
                            remediation,
                        )
                        .with_details(serde_json::json!({
                            "mode": mode,
                            "status": entry.status.as_str(),
                            "available": entry.available,
                            "capabilities": entry.capabilities,
                        })),
                    );
                }
                mode_contract::ProbeState::Unprobed => {
                    let code = ErrorCode::CapabilityModeUnavailable;
                    let remediation = Remediation::for_code(
                        code,
                        format!("Probe host capabilities for mode {mode} before relying on it."),
                    )
                    .step(RemediationStep::stage_command(
                        "modes",
                        &["stage", "modes", "--mode", mode.as_str(), "--json"],
                    ))
                    .do_not("assume mode availability from offline defaults");
                    checks.push(
                        DoctorCheck::fail(
                            &format!("mode.{mode}"),
                            "mode",
                            code,
                            format!("mode {mode} availability is unprobed on this host"),
                            remediation,
                        )
                        .with_details(serde_json::json!({
                            "mode": mode,
                            "status": entry.status.as_str(),
                            "available": entry.available,
                            "capabilities": entry.capabilities,
                        })),
                    );
                }
            }
        }
    } else {
        let summary = modes_report
            .modes
            .iter()
            .map(|entry| format!("{}={}", entry.id, entry.status.as_str()))
            .collect::<Vec<_>>()
            .join(" ");
        let capability_summary: serde_json::Map<String, Value> = modes_report
            .modes
            .iter()
            .map(|entry| (entry.id.to_string(), serde_json::json!(entry.capabilities)))
            .collect();
        checks.push(
            DoctorCheck::pass("modes.contract", "mode", summary)
                .with_details(serde_json::json!({"capabilities": capability_summary})),
        );
    }

    #[cfg(target_os = "macos")]
    checks.push(DoctorCheck::pass("platform", "host", "macOS host detected"));
    #[cfg(not(target_os = "macos"))]
    checks.push(DoctorCheck::not_checked(
        "platform",
        "host",
        "non-macOS host: macOS session/label probes not run",
    ));

    match &loaded_config {
        Some(config) => {
            let now_unix = now().max(0) as u64;
            let shadow_enabled = config.shadow.enabled;
            let shadow_details = json!({
                "enabled": shadow_enabled,
                "default_off_safe": !shadow_enabled,
            });
            if shadow_enabled {
                checks.push(
                    DoctorCheck::warn_summary(
                        "shadow",
                        "shadow",
                        None,
                        "shadow.enabled is true (opt-in; requires per-run consent)",
                        None,
                    )
                    .with_details(shadow_details),
                );
            } else {
                checks.push(
                    DoctorCheck::pass("shadow", "shadow", "shadow.enabled is false (safe default)")
                        .with_details(shadow_details),
                );
            }

            match lease_status(&lease_path(config), now_unix) {
                Ok(None) => checks.push(
                    DoctorCheck::pass("lease", "lease", "no host lease file present").with_details(
                        json!({
                            "held": false,
                            "state": null,
                            "owner": null,
                            "reason": null,
                            "expires_at_unix": null,
                        }),
                    ),
                ),
                Ok(Some((lease, state))) => {
                    let state_name = match state {
                        LeaseState::Active => "active",
                        LeaseState::Expired => "expired",
                    };
                    let held = state == LeaseState::Active;
                    let details = json!({
                        "held": held,
                        "state": state_name,
                        "owner": lease.owner,
                        "reason": lease.reason,
                        "expires_at_unix": lease.expires_at_unix,
                    });
                    if held {
                        checks.push(
                            DoctorCheck::warn_summary(
                                "lease",
                                "lease",
                                Some(ErrorCode::PolicyLeaseConflict),
                                "host lease is active",
                                Some(
                                    "Wait for the current lease owner to release or expire; never force-release another owner.",
                                ),
                            )
                            .with_details(details),
                        );
                    } else {
                        checks.push(
                            DoctorCheck::pass("lease", "lease", "host lease is expired")
                                .with_details(details),
                        );
                    }
                }
                Err(error) => checks.push(DoctorCheck::fail_summary(
                    "lease",
                    "lease",
                    stage_core::error::from_legacy_error(&error).code,
                    format!(
                        "host lease file {} could not be read or is malformed: {error}",
                        lease_path(config).display()
                    ),
                    "Repair or remove only an expired/malformed lease through the documented lease workflow.",
                )),
            }

            let registry = registry_path(config);
            match list_stages(&registry, true) {
                Ok(stages) => {
                    let destroyed = stages
                        .iter()
                        .filter(|stage| stage.state == StageLifecycleState::Destroyed)
                        .count();
                    match check_concurrency_budget(&registry, 16) {
                        Ok(budget) => {
                            let details = json!({
                                "path": "registry",
                                "count": stages.len(),
                                "destroyed": destroyed,
                                "running": stages.iter().filter(|stage| stage.state == StageLifecycleState::Running).count(),
                                "concurrency_budget_16gb": budget,
                            });
                            if budget.ok {
                                checks.push(
                                    DoctorCheck::pass(
                                        "stages",
                                        "registry",
                                        "stages registry is within budget",
                                    )
                                    .with_details(details),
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
                                    .with_details(details),
                                );
                            }
                        }
                        Err(error) => checks.push(DoctorCheck::fail_summary(
                            "stages",
                            "registry",
                            stage_core::error::from_legacy_error(&error).code,
                            format!(
                                "stages registry budget could not be computed for {}: {error}",
                                registry.display()
                            ),
                            "Inspect the stages registry for malformed records.",
                        )),
                    }
                }
                Err(error) => checks.push(DoctorCheck::fail_summary(
                    "stages",
                    "registry",
                    stage_core::error::from_legacy_error(&error).code,
                    format!(
                        "stages registry {} could not be read: {error}",
                        registry.display()
                    ),
                    "Inspect the stages registry file for malformed JSON.",
                )),
            }

            match list_requests(&approvals_path(config), None, None, now_unix) {
                Ok(requests) => {
                    let pending = requests
                        .iter()
                        .filter(|request| request.status == ApprovalStatus::Pending)
                        .count();
                    let expired = requests
                        .iter()
                        .filter(|request| request.status == ApprovalStatus::Expired)
                        .count();
                    let details = json!({
                        "pending": pending,
                        "expired": expired,
                        "total": requests.len(),
                    });
                    checks.push(
                        DoctorCheck::pass("approvals", "approvals", "approvals queue readable")
                            .with_details(details),
                    );
                }
                Err(error) => checks.push(DoctorCheck::fail_summary(
                    "approvals",
                    "approvals",
                    stage_core::error::from_legacy_error(&error).code,
                    format!(
                        "approvals queue {} could not be read: {error}",
                        approvals_path(config).display()
                    ),
                    "Inspect the approvals queue file for malformed JSON.",
                )),
            }

            match stage_platform::evidence_ops::audit_evidence_tree(&config.evidence_root(), false)
            {
                Ok(audit) => {
                    let mut problems = audit.invalid.clone();
                    problems.extend(audit.symlinks.iter().cloned());
                    problems.extend(audit.unreadable.iter().cloned());
                    if problems.is_empty() {
                        checks.push(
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
                                "root": config.evidence_root().display().to_string(),
                            })),
                        );
                    } else {
                        checks.push(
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
                            .with_details(json!({"paths": problems})),
                        );
                    }
                }
                Err(error) => checks.push(DoctorCheck::fail_summary(
                    "evidence",
                    "evidence",
                    error.code,
                    error.message,
                    "Inspect the evidence directory permissions and malformed entries.",
                )),
            }

            match read_events(&events_path(config), None, None, None, None) {
                Ok(events) => {
                    checks.push(
                        DoctorCheck::pass("events", "events", "event stream readable")
                            .with_details(json!({"count": events.len()})),
                    );
                }
                Err(error) => checks.push(DoctorCheck::fail_summary(
                    "events",
                    "events",
                    stage_core::error::from_legacy_error(&error).code,
                    format!(
                        "event stream {} could not be read: {error}",
                        events_path(config).display()
                    ),
                    "Inspect the events log for malformed lines.",
                )),
            }

            match stage_platform::evidence_ops::pending_cleanup_markers(&config.evidence_root()) {
                Ok(markers) if markers.is_empty() => checks.push(
                    DoctorCheck::pass("evidence.cleanup", "evidence", "no pending cleanup markers")
                        .with_details(json!({"pending_cleanup_markers": 0})),
                ),
                Ok(markers) => checks.push(
                    DoctorCheck::fail(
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
                ),
                Err(error) => checks.push(DoctorCheck::fail_summary(
                    "evidence.cleanup",
                    "evidence",
                    error.code,
                    error.message,
                    "Inspect pending-cleanup directory permissions.",
                )),
            }

            let socket_path = stage_platform::config::socket_path(config);
            match std::fs::symlink_metadata(&socket_path) {
                Ok(meta) if meta.file_type().is_socket() => checks.push(
                    DoctorCheck::pass("daemon.socket", "daemon", "daemon socket present")
                        .with_details(json!({
                            "present": true,
                            "path": socket_path.display().to_string(),
                        })),
                ),
                Ok(_) => checks.push(
                    DoctorCheck::fail_summary(
                        "daemon.socket",
                        "daemon",
                        ErrorCode::DaemonUnavailable,
                        format!(
                            "daemon socket path {} exists but is not a socket",
                            socket_path.display()
                        ),
                        "Inspect and remove the stale path or restart `staged`.",
                    )
                    .with_details(json!({
                        "present": true,
                        "path": socket_path.display().to_string(),
                    })),
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => checks.push(
                    DoctorCheck::warn_summary(
                        "daemon.socket",
                        "daemon",
                        Some(ErrorCode::DaemonUnavailable),
                        format!("daemon socket not present at {}", socket_path.display()),
                        Some("Run `stage setup daemon` when daemon functionality is needed."),
                    )
                    .with_details(json!({
                        "present": false,
                        "path": socket_path.display().to_string(),
                    })),
                ),
                Err(error) => checks.push(
                    DoctorCheck::fail_summary(
                        "daemon.socket",
                        "daemon",
                        ErrorCode::HostIoError,
                        format!(
                            "daemon socket {} could not be inspected: {error}",
                            socket_path.display()
                        ),
                        "Inspect runtime directory permissions and restart `staged`.",
                    )
                    .with_details(json!({
                        "present": false,
                        "path": socket_path.display().to_string(),
                    })),
                ),
            }
        }
        None => {
            for (id, category, message) in [
                (
                    "shadow",
                    "shadow",
                    "shadow safety not checked without host config",
                ),
                (
                    "lease",
                    "lease",
                    "lease state not checked without host config",
                ),
                (
                    "stages",
                    "registry",
                    "stages registry not checked without host config",
                ),
                (
                    "approvals",
                    "approvals",
                    "approvals queue not checked without host config",
                ),
                (
                    "evidence",
                    "evidence",
                    "evidence inventory not checked without host config",
                ),
                (
                    "events",
                    "events",
                    "event stream not checked without host config",
                ),
                (
                    "evidence.cleanup",
                    "evidence",
                    "evidence cleanup markers not checked without host config",
                ),
                (
                    "daemon.socket",
                    "daemon",
                    "daemon socket not checked without host config",
                ),
            ] {
                checks.push(DoctorCheck::not_checked(id, category, message));
            }
        }
    }

    let evidence_root = loaded_config
        .as_ref()
        .map(|cfg| cfg.evidence_root())
        .unwrap_or_else(|| stage_engine::roots::EngineRoots::from_env().evidence_root);
    let state_root = stage_engine::roots::EngineRoots::from_env().state_root;
    let now_unix = now().max(0) as u64;
    // Lockfile consistency and provenance summary.
    match discover_manifest(None).and_then(stage_project::load_discovered) {
        Ok(loaded) => match stage_project::build_plan(&loaded, &PlanOptions::default()) {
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
            Err(error) => {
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
                checks.push(
                    DoctorCheck::fail_summary(
                        "lockfile",
                        "lockfile",
                        code,
                        format!("plan could not be built for lockfile verification: {detail}"),
                        "Restore read access to project inputs and re-run `stage doctor --json`.",
                    )
                    .with_details(json!({"errors": error.errors})),
                );
            }
        },
        Err(_) => checks.push(DoctorCheck::not_checked(
            "lockfile",
            "lockfile",
            "lockfile/provenance consistency not checked without a valid manifest",
        )),
    }
    match stage_platform::evidence_ops::audit_evidence_tree(&evidence_root, deep) {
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
                error.message,
                "Inspect the evidence root permissions and malformed entries.",
            ));
        }
    }
    match stage_platform::disk::free_bytes(&evidence_root) {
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
    match stage_platform::evidence_ops::stale_staging_dirs(
        &evidence_root,
        now_unix,
        stage_platform::evidence_ops::RETENTION_STAGING_GRACE_SECS,
    ) {
        Ok(staging) => {
            let stale_staging = staging
                .iter()
                .filter(|item| item.get("stale").and_then(Value::as_bool) == Some(true))
                .count();
            if stale_staging > 0 {
                checks.push(
                    DoctorCheck::fail_summary(
                        "evidence.staging",
                        "evidence",
                        ErrorCode::DaemonStateStale,
                        format!("{stale_staging} stale staging run(s) require crash recovery"),
                        "Start or restart staged (or run `stage test`) so stale staging is recovered as incomplete evidence.",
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
            "Inspect staging directory permissions.",
        )),
    }
    match stage_platform::events_v2::EventLog::new(evidence_root.clone())
        .validate_all()
        .and_then(|()| {
            stage_platform::events_v2::EventLog::new(evidence_root.clone()).read_after(
                None,
                &stage_platform::events_v2::EventFilter::default(),
                Some(1),
                200,
            )
        }) {
        Ok(page) => checks.push(
            DoctorCheck::pass(
                "events.retention",
                "events",
                format!(
                    "event seq monotonic through {}; retained_from_seq={}",
                    page.next_seq, page.retained_from_seq,
                ),
            )
            .with_details(json!({
                "next_seq": page.next_seq,
                "retained_from_seq": page.retained_from_seq,
            })),
        ),
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "events.retention",
            "events",
            error.code,
            error.message,
            "Inspect the events log and state file for corruption.",
        )),
    }
    let journal_path = state_root.join("journal.jsonl");
    let journal_check: std::result::Result<(usize, bool), String> =
        match std::fs::symlink_metadata(&journal_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok((0, false)),
            Err(error) => Err(format!(
                "inspect journal {}: {error}",
                journal_path.display()
            )),
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Err(format!(
                "journal {} is not a regular file",
                journal_path.display()
            )),
            Ok(_) => match std::fs::read_to_string(&journal_path) {
                Err(error) => Err(format!("read journal {}: {error}", journal_path.display())),
                Ok(text) => {
                    let mut entries = 0usize;
                    let mut parse_error: Option<String> = None;
                    for (index, line) in text.lines().enumerate() {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<stage_engine::journal::JournalEntry>(trimmed) {
                            Ok(_) => entries += 1,
                            Err(error) => {
                                parse_error = Some(format!(
                                    "journal {} line {} is invalid: {error}",
                                    journal_path.display(),
                                    index + 1
                                ));
                                break;
                            }
                        }
                    }
                    if let Some(message) = parse_error {
                        Err(message)
                    } else {
                        let mut sidecar_error: Option<String> = None;
                        for name in ["journal.lock", "journal.snapshot.json"] {
                            let side = state_root.join(name);
                            match std::fs::symlink_metadata(&side) {
                                Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                                    sidecar_error = Some(format!(
                                        "journal sidecar {} is not a regular file",
                                        side.display()
                                    ));
                                    break;
                                }
                                Ok(_) => {
                                    if let Err(error) = std::fs::File::open(&side) {
                                        sidecar_error = Some(format!(
                                            "read journal sidecar {}: {error}",
                                            side.display()
                                        ));
                                        break;
                                    }
                                }
                                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                                Err(error) => {
                                    sidecar_error = Some(format!(
                                        "inspect journal sidecar {}: {error}",
                                        side.display()
                                    ));
                                    break;
                                }
                            }
                        }
                        match sidecar_error {
                            Some(message) => Err(message),
                            None => Ok((entries, true)),
                        }
                    }
                }
            },
        };
    match journal_check {
        Ok((entries, present)) => checks.push(
            DoctorCheck::pass(
                "recovery.state",
                "runtime",
                if present {
                    format!(
                        "journal {} readable ({entries} entries); pending recovery is reconciled by staged",
                        journal_path.display()
                    )
                } else {
                    format!(
                        "no journal present at {}; no pending recovery operations reported",
                        journal_path.display()
                    )
                },
            )
            .with_details(json!({
                "path": journal_path.display().to_string(),
                "present": present,
                "entries": entries,
            })),
        ),
        Err(message) => checks.push(DoctorCheck::fail_summary(
            "recovery.state",
            "runtime",
            ErrorCode::DaemonRecoveryRequired,
            message,
            "Inspect journal state and restore read access before retrying.",
        )),
    }
    let daemon_log_path = state_root.join("logs").join("daemon.ndjson");
    let daemon_logs = stage_platform::evidence_ops::read_ndjson_tail(&daemon_log_path, 50);
    match daemon_logs {
        Ok(lines) if daemon_log_path.exists() => checks.push(
            DoctorCheck::pass(
                "daemon.logs",
                "daemon",
                format!("daemon log readable ({} recent line(s))", lines.len()),
            )
            .with_details(json!({"path": "logs/daemon.ndjson", "lines": lines.len()})),
        ),
        Ok(_) => checks.push(DoctorCheck::not_checked(
            "daemon.logs",
            "daemon",
            "no daemon log file present yet",
        )),
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "daemon.logs",
            "daemon",
            error.code,
            error.message,
            "Inspect the daemon log permissions.",
        )),
    }
    let health_path = state_root.join("health.json");
    match std::fs::read_to_string(&health_path) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(value) => {
                let status = value
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                if status == "ok" {
                    checks.push(
                        DoctorCheck::pass(
                            "daemon.health",
                            "daemon",
                            "daemon health snapshot is ok",
                        )
                        .with_details(json!({
                            "status": status,
                            "last_event_seq": value.get("last_event_seq"),
                            "path": health_path.display().to_string(),
                        })),
                    );
                } else if status == "degraded" {
                    checks.push(
                        DoctorCheck::warn(
                            "daemon.health",
                            "daemon",
                            Some(ErrorCode::DaemonRecoveryRequired),
                            "daemon health snapshot is degraded",
                            None,
                        )
                        .with_details(json!({
                            "status": status,
                            "path": health_path.display().to_string(),
                        })),
                    );
                } else {
                    checks.push(
                        DoctorCheck::fail_summary(
                            "daemon.health",
                            "daemon",
                            ErrorCode::DaemonRecoveryRequired,
                            format!("daemon health snapshot is {status}"),
                            "Run `stage doctor --json` and inspect the daemon health checks.",
                        )
                        .with_details(json!({
                            "status": status,
                            "path": health_path.display().to_string(),
                        })),
                    );
                }
            }
            Err(error) => checks.push(DoctorCheck::fail_summary(
                "daemon.health",
                "daemon",
                ErrorCode::ConfigInvalidToml,
                format!(
                    "daemon health snapshot {} is invalid JSON: {error}",
                    health_path.display()
                ),
                "Inspect or remove the malformed derived health snapshot and restart staged.",
            )),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            checks.push(DoctorCheck::not_checked(
                "daemon.health",
                "daemon",
                format!(
                    "no daemon health snapshot present at {}",
                    health_path.display()
                ),
            ))
        }
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "daemon.health",
            "daemon",
            ErrorCode::HostIoError,
            format!(
                "read daemon health snapshot {}: {error}",
                health_path.display()
            ),
            "Inspect state directory permissions or restart staged to rewrite health.json.",
        )),
    }
    checks.push(
        DoctorCheck::pass(
            "mode.capabilities",
            "mode",
            "mode capability catalog evaluated from observed host facts",
        )
        .with_details(json!({
            "catalog_version": mode_contract::CAPABILITY_CATALOG_VERSION,
            "modes": modes_report.modes.iter().map(|entry| json!({
                "mode": entry.id.as_str(),
                "status": entry.status.as_str(),
                "available": entry.available,
            })).collect::<Vec<_>>(),
        })),
    );
    let probe_facts_sip = probe_facts.sip_posture.value().copied();
    if offline {
        checks.push(DoctorCheck::not_checked(
            "sip.posture",
            "mode",
            "offline: SIP posture probe not run",
        ));
    } else if let Some(posture) = probe_facts_sip {
        checks.push(
            DoctorCheck::pass(
                "sip.posture",
                "mode",
                format!("observed SIP posture: {}", posture.as_str()),
            )
            .with_details(json!({"posture": posture.as_str()})),
        );
    } else {
        checks.push(DoctorCheck::not_checked(
            "sip.posture",
            "mode",
            "SIP posture probe unavailable on this host",
        ));
    }
    if parsed_mode == Some(ModeId::Bare) {
        if offline || probe_facts_sip.is_none() {
            checks.push(DoctorCheck::not_checked(
                "bare.sip_posture",
                "mode",
                "Bare SIP posture validation requires live macOS host facts",
            ));
        } else if probe_facts_sip == Some(SipPosture::CustomWithoutFs) {
            checks.push(DoctorCheck::pass(
                "bare.sip_posture",
                "mode",
                "Bare SIP posture is custom_without_fs",
            ));
        } else {
            checks.push(
                DoctorCheck::fail(
                    "bare.sip_posture",
                    "mode",
                    ErrorCode::CapabilitySipPostureMismatch,
                    "Bare requires SIP with filesystem protections disabled",
                    Remediation::for_code(
                        ErrorCode::CapabilitySipPostureMismatch,
                        stage_core::sip::SIP_RECOVERY_INSTRUCTION,
                    )
                    .do_not("change SIP through Stage automatically"),
                )
                .with_details(json!({"observed": probe_facts_sip})),
            );
        }
        checks.push(DoctorCheck::not_checked(
            "bare.login_quorum",
            "mode",
            "protected login-quorum profile validation requires the macOS login session",
        ));
    } else {
        checks.push(DoctorCheck::not_checked(
            "bare.sip_posture",
            "mode",
            "Bare not selected; SIP posture check not run",
        ));
        checks.push(DoctorCheck::not_checked(
            "bare.login_quorum",
            "mode",
            "protected login-quorum profile validation requires the macOS login session",
        ));
    }
    for (id, category, message) in [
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
    ] {
        checks.push(DoctorCheck::not_checked(id, category, message));
    }
    match stage_platform::evidence_ops::latest_failed_runs(&evidence_root, 10) {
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
            "Inspect evidence metadata readability.",
        )),
    }
    let mut fixes = Vec::new();
    if fix {
        match stage_platform::evidence_ops::safe_user_scope_fixes(&evidence_root, now_unix) {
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
                "Inspect evidence root permissions and retry `stage doctor --fix`.",
            )),
        }
    }
    let report = DoctorReport::new(offline, parsed_mode, checks);
    let errors = report.failing_errors(0);
    let warnings = report.warning_errors(0);
    let mut result = report.to_value();
    let report_for_bundle = result.clone();
    if let Some(object) = result.as_object_mut() {
        if !fixes.is_empty() {
            object.insert(String::from("fixes"), json!(fixes));
        }
        object.insert(String::from("deep"), json!(deep));
        if let Some(out) = bundle_out {
            let redactor = cli_redactor_for(config_path);
            let log_tail = stage_platform::evidence_ops::read_ndjson_tail(&daemon_log_path, 50)
                .map_err(|error| anyhow!(error.message))?;
            let stable_timestamp =
                stage_platform::evidence_ops::deterministic_evidence_timestamp(&evidence_root)
                    .map_err(|error| anyhow!(error.message))?;
            let (entries, redacted_fields) = stage_platform::evidence_ops::doctor_bundle_entries(
                &report_for_bundle,
                &redactor,
                stable_timestamp,
                log_tail,
            )
            .map_err(|error| anyhow!(error.message))?;
            let target = if out.to_string_lossy().ends_with('/') || out.is_dir() {
                out.join("doctor.stage-diag.tar.gz")
            } else {
                out.to_path_buf()
            };
            let bytes =
                stage_platform::evidence_archive::write_diagnostic_archive(&target, entries)
                    .map_err(|error| anyhow!(error.message))?;
            let pruned = stage_platform::evidence_ops::prune_doctor_bundles(
                &evidence_root,
                stage_platform::evidence_ops::RETENTION_DOCTOR_BUNDLES,
            )
            .map_err(|error| anyhow!(error.message))?;
            object.insert(
                String::from("bundle"),
                json!({
                    "path": target.to_string_lossy(),
                    "bytes": bytes,
                    "deterministic": true,
                    "redacted": true,
                    "redacted_fields": redacted_fields,
                    "rules_version": stage_core::redact::REDACTION_RULES_VERSION,
                    "excludes": ["visual-artifacts", "raw-logs", "secrets"],
                    "trimmed_doctor_bundles": pruned,
                }),
            );
        }
    }
    let ctx = deterministic_ctx("stage.doctor", parsed_mode.map(|mode| mode.to_string()));
    let envelope = if errors.is_empty() {
        ErrorEnvelope::success_with(
            ctx,
            result,
            CleanupReport::not_required(),
            PartialState::none(),
            warnings,
            EvidenceRef::default(),
        )
    } else {
        ErrorEnvelope::failure_with(
            ctx,
            errors,
            CleanupReport::not_required(),
            PartialState::none(),
            warnings,
            EvidenceRef::default(),
            Some(result),
        )
    };
    Ok(print_envelope(cli, &envelope, |value| {
        let lines: Vec<String> = value["checks"]
            .as_array()
            .map(|checks| {
                checks
                    .iter()
                    .map(|check| {
                        format!(
                            "{:<22} {:<9} {}",
                            check["id"].as_str().unwrap_or("?"),
                            check["status"].as_str().unwrap_or("?"),
                            check["message"].as_str().unwrap_or("")
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        lines.join("\n")
    }))
}
