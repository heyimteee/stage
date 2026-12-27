use crate::*;
use std::os::unix::fs::FileTypeExt;

pub(crate) struct DoctorArgs<'a> {
    pub(crate) offline: bool,
    pub(crate) online: bool,
    pub(crate) deep: bool,
    pub(crate) mode_arg: Option<&'a str>,
    pub(crate) install_layout_arg: Option<&'a Path>,
    pub(crate) bundle_out: Option<&'a Path>,
    pub(crate) fix: bool,
}

pub(crate) fn cmd_doctor(cli: &Cli, args: DoctorArgs<'_>) -> Result<i32> {
    let DoctorArgs {
        offline,
        online,
        deep,
        mode_arg,
        install_layout_arg,
        bundle_out,
        fix,
    } = args;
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

    let loaded_config = configured_config().cloned();
    if loaded_config.is_some() {
        checks.push(DoctorCheck::pass(
            "config",
            "config",
            "host config is valid",
        ));
    } else {
        checks.push(DoctorCheck::fail_summary(
            "config",
            "config",
            ErrorCode::ConfigNotInitialized,
            "host config was not loaded at process start",
            "Fix the user-scope config.toml, then re-run `stage doctor --json`.",
        ));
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
            checks.push(stage_platform::doctor::shadow_check(config));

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

            checks.push(stage_platform::doctor::stages_registry_check(config));

            checks.push(stage_platform::doctor::approvals_queue_check(
                config, now_unix,
            ));

            checks.push(stage_platform::doctor::legacy_evidence_inventory_check(
                &config.evidence_root(),
            ));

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

            checks.push(stage_platform::doctor::evidence_cleanup_check(
                &config.evidence_root(),
            ));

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
    let engine_roots = stage_engine::roots::EngineRoots::from_env();
    let state_root = engine_roots.state_root.clone();
    let runtime_root = engine_roots.runtime_root.clone();
    let now_unix = now().max(0) as u64;
    // Lockfile consistency and provenance summary.
    match discover_manifest(None).and_then(stage_project::load_discovered) {
        Ok(loaded) => match stage_project::build_plan(&loaded, &PlanOptions::default()) {
            Ok(outcome) => checks.push(stage_platform::doctor::lockfile_outcome_check(&outcome)),
            Err(error) => checks.push(stage_platform::doctor::lockfile_plan_failure(&error)),
        },
        Err(_) => checks.push(DoctorCheck::not_checked(
            "lockfile",
            "lockfile",
            "lockfile/provenance consistency not checked without a valid manifest",
        )),
    }
    checks.extend(
        stage_platform::doctor::evidence_integrity_permissions_checks(&evidence_root, deep),
    );

    checks.push(stage_platform::doctor::evidence_free_space_check(
        &evidence_root,
    ));

    checks.push(stage_platform::doctor::evidence_staging_check(
        &evidence_root,
        now_unix,
        stage_platform::evidence_ops::RETENTION_STAGING_GRACE_SECS,
    ));

    let event_log = stage_platform::events_v2::EventLog::new(
        evidence_root.clone(),
        configured_redactor().clone(),
    );
    match event_log.validate_all().and_then(|()| {
        event_log.read_after(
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
            error.message.clone(),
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
    // Runtime locks are inspected directly (never trusted from health.json).
    checks.push(stage_platform::doctor::runtime_locks_check(
        &runtime_root,
        stage_engine::locks::inspect_runtime_locks(&runtime_root).and_then(|inspections| {
            inspections
                .iter()
                .map(|inspection| {
                    serde_json::to_value(inspection).map_err(|error| {
                        StageError::new(
                            ErrorCode::HarnessInternalError,
                            Phase::Report,
                            format!("encode runtime lock inspection: {error}"),
                        )
                    })
                })
                .collect()
        }),
    ));
    let daemon_log_path = state_root.join("logs").join("daemon.ndjson");
    checks.push(stage_platform::doctor::daemon_logs_check(
        stage_platform::evidence_ops::read_ndjson_tail(&daemon_log_path, 50),
        daemon_log_path.exists(),
    ));
    let health_path = state_root.join("health.json");
    match std::fs::read_to_string(&health_path) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(value) => {
                let status = value
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                // Unknown freshness is never "ok": a missing cadence, timestamp or clock reading
                // makes the snapshot not_checked.
                let stale_after_ms = value
                    .get("stale_after_ms")
                    .and_then(Value::as_u64)
                    .filter(|value| *value > 0);
                let json_refreshed_ms = value.get("refreshed_at_unix_ms").and_then(Value::as_u64);
                let mtime_ms = std::fs::metadata(&health_path)
                    .and_then(|meta| meta.modified())
                    .ok()
                    .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
                let refreshed_ms = match (json_refreshed_ms, mtime_ms) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    _ => None,
                };
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
                let age_ms = match (refreshed_ms, now_ms) {
                    (Some(refreshed), Some(now)) => Some(now.saturating_sub(refreshed)),
                    _ => None,
                };
                let fresh = match (age_ms, stale_after_ms) {
                    (Some(age), Some(limit)) => age <= limit,
                    _ => false,
                };
                if !fresh && status == "unhealthy" {
                    // A stale unhealthy record is still evidence of a failure; staleness only
                    // stops a stale *ok* from counting.
                    checks.push(
                        DoctorCheck::fail_summary(
                            "daemon.health",
                            "daemon",
                            ErrorCode::DaemonRecoveryRequired,
                            format!(
                                "daemon health snapshot is unhealthy (and stale){}",
                                failed_checks_suffix(&value)
                            ),
                            "Run `stage doctor --json` and inspect the daemon health checks.",
                        )
                        .with_details(json!({
                            "status": status,
                            "stale": true,
                            "age_ms": age_ms,
                            "stale_after_ms": stale_after_ms,
                            "reason": value.get("reason").cloned().unwrap_or(Value::Null),
                            "path": health_path.display().to_string(),
                        })),
                    );
                } else if !fresh {
                    checks.push(
                        DoctorCheck::not_checked(
                            "daemon.health",
                            "daemon",
                            format!(
                                "daemon health snapshot is stale or has unknown freshness (age {} ms, limit {} ms); not checked",
                                age_ms.map_or_else(|| String::from("unknown"), |age| age.to_string()),
                                stale_after_ms.map_or_else(|| String::from("unknown"), |limit| limit.to_string())
                            ),
                        )
                        .with_details(json!({
                            "status": status,
                            "stale": true,
                            "age_ms": age_ms,
                            "stale_after_ms": stale_after_ms,
                            "path": health_path.display().to_string(),
                        })),
                    );
                } else if status == "ok" {
                    checks.push(
                        DoctorCheck::pass(
                            "daemon.health",
                            "daemon",
                            "daemon health snapshot is ok",
                        )
                        .with_details(json!({
                            "status": status,
                            "age_ms": age_ms,
                            "stale_after_ms": stale_after_ms,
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
                            "age_ms": age_ms,
                            "path": health_path.display().to_string(),
                        })),
                    );
                } else {
                    checks.push(
                        DoctorCheck::fail_summary(
                            "daemon.health",
                            "daemon",
                            ErrorCode::DaemonRecoveryRequired,
                            format!(
                                "daemon health snapshot is {status}{}",
                                failed_checks_suffix(&value)
                            ),
                            "Run `stage doctor --json` and inspect the daemon health checks.",
                        )
                        .with_details(json!({
                            "status": status,
                            "age_ms": age_ms,
                            "reason": value.get("reason").cloned().unwrap_or(Value::Null),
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
        } else {
            checks.push(bare_sip_posture_check(probe_facts_sip));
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
    checks.extend(stage_platform::doctor::platform_probe_not_checked_checks());
    checks.push(stage_platform::doctor::recent_failed_runs_check(
        &evidence_root,
    ));
    let mut fixes = Vec::new();
    if fix {
        let (applied, check) = stage_platform::doctor::fix_apply_check(&evidence_root, now_unix);
        fixes = applied;
        checks.push(check);
    }
    checks.push(crate::doctor::installer_trust_check(
        install_layout_arg,
        loaded_config.as_ref(),
    ));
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
            let redactor = configured_redactor();
            let log_tail = stage_platform::evidence_ops::read_ndjson_tail(&daemon_log_path, 50)
                .map_err(|error| anyhow!(error.message.clone()))?;
            let stable_timestamp =
                stage_platform::evidence_ops::deterministic_evidence_timestamp(&evidence_root)
                    .map_err(|error| anyhow!(error.message.clone()))?;
            let (entries, redacted_fields) = stage_platform::evidence_ops::doctor_bundle_entries(
                &report_for_bundle,
                redactor,
                stable_timestamp,
                log_tail,
            )
            .map_err(|error| anyhow!(error.message.clone()))?;
            let target = if out.to_string_lossy().ends_with('/') || out.is_dir() {
                out.join("doctor.stage-diag.tar.gz")
            } else {
                out.to_path_buf()
            };
            let bytes =
                stage_platform::evidence_archive::write_diagnostic_archive(&target, entries)
                    .map_err(|error| anyhow!(error.message.clone()))?;
            let pruned = stage_platform::evidence_ops::prune_doctor_bundles(
                &evidence_root,
                stage_platform::evidence_ops::RETENTION_DOCTOR_BUNDLES,
            )
            .map_err(|error| anyhow!(error.message.clone()))?;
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

/// `: <id>: <message>; ...` for the failed checks recorded in a daemon health snapshot, so a
/// doctor failure names the failing target rather than only the overall status. The snapshot
/// was redacted when the daemon wrote it.
fn failed_checks_suffix(snapshot: &Value) -> String {
    let Some(checks) = snapshot.get("checks").and_then(Value::as_array) else {
        return String::new();
    };
    let failed: Vec<String> = checks
        .iter()
        .filter(|check| check.get("status").and_then(Value::as_str) == Some("fail"))
        .filter_map(|check| {
            let id = check.get("id").and_then(Value::as_str)?;
            let message = check.get("message").and_then(Value::as_str)?;
            Some(format!("{id}: {message}"))
        })
        .collect();
    if failed.is_empty() {
        String::new()
    } else {
        format!(": {}", failed.join("; "))
    }
}

/// The `bare.sip_posture` check for an observed host posture.
fn bare_sip_posture_check(observed: Option<SipPosture>) -> DoctorCheck {
    if observed == Some(SipPosture::CustomWithoutFs) {
        return DoctorCheck::pass(
            "bare.sip_posture",
            "mode",
            "Bare SIP posture is custom_without_fs",
        );
    }
    DoctorCheck::fail(
        "bare.sip_posture",
        "mode",
        ErrorCode::CapabilitySipPostureMismatch,
        "Bare requires SIP with filesystem protections disabled",
        stage_core::mode::sip_posture_mismatch_remediation(
            stage_core::mode::SIP_REQUIREMENT_CUSTOM_WITHOUT_FS,
        ),
    )
    .with_details(json!({"observed": observed}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sip_mismatch_failure_always_carries_remediation_steps() {
        // On macOS with SIP enabled this check fails next to the `mode.bare` check; whichever
        // error is reported first must tell the operator what to do.
        let check = bare_sip_posture_check(Some(SipPosture::Full));
        let remediation = check.remediation.expect("failing check has remediation");
        assert!(!remediation.steps.is_empty(), "{remediation:?}");
        // Redaction must never delete remediation steps.
        let value = serde_json::to_value(&remediation).expect("remediation json");
        let redactor = stage_platform::config::neutral_redactor().expect("redactor");
        let scrubbed = redactor.scrub_value(&value);
        assert_eq!(
            scrubbed["steps"].as_array().map(Vec::len),
            Some(remediation.steps.len()),
            "{scrubbed}"
        );
    }
}
