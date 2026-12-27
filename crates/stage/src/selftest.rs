use serde_json::{json, Value};

use stage_core::error::{CleanupReport, ErrorCode, ErrorEnvelope, Phase, StageError};
use stage_core::mode::ModeId;

use super::client::DaemonClient;
use super::{daemon_errors, deterministic_ctx, failure_envelope, print_envelope, Cli};
#[cfg(target_os = "macos")]
fn selftest_machine_snapshot() -> std::result::Result<Value, StageError> {
    use stage_macos::ProcessRunner as _;
    let runner = crate::setup::setup_runner();
    let run = |argv: &[&str]| -> std::result::Result<String, StageError> {
        let owned: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        let output = runner.run(&owned, 5_000)?;
        if !output.success {
            return Err(StageError::new(
                ErrorCode::HostCommandFailed,
                Phase::Preflight,
                format!("read-only probe '{}' failed", argv.join(" ")),
            ));
        }
        Ok(output.stdout.trim().to_owned())
    };
    let console = stage_macos::probe_console_identity(&runner)
        .map_err(|error| StageError::new(error.code, Phase::Preflight, error.message.clone()))?;
    let console_uid = console.uid;
    let console_account = console.account;
    let machine_model = run(&["/usr/sbin/sysctl", "-n", "hw.model"])?;
    let power = run(&["/usr/bin/pmset", "-g", "custom"])?;
    let hid_input = stage_macos::input::hid_input_state(&runner)?;
    let processes = run(&["/bin/ps", "-axo", "uid=,lstart=,pid=,comm="])?;
    let console_loginwindow: Vec<&str> = processes
        .lines()
        .filter(|line| {
            let Some(uid_text) = line.split_whitespace().next() else {
                return false;
            };
            let comm = line.split_whitespace().last().unwrap_or("");
            uid_text.parse::<u32>().ok() == Some(console_uid)
                && comm.rsplit('/').next() == Some("loginwindow")
        })
        .collect();
    if console_loginwindow.len() != 1 {
        return Err(StageError::new(
            ErrorCode::HarnessInvariantViolation,
            Phase::Preflight,
            format!(
                "console session probe expected one console loginwindow, observed {}",
                console_loginwindow.len()
            ),
        ));
    }
    let console_session = console_loginwindow.join("\n");
    Ok(json!({
        "schema_version": 1,
        "source": "host_probe",
        "console_uid": console_uid,
        "console_account_sha256": stage_core::evidence_v2::sha256_hex(console_account.as_bytes()),
        "console_loginwindow_count": console_loginwindow.len(),
        "console_loginwindow_sha256": stage_core::evidence_v2::sha256_hex(console_session.as_bytes()),
        "machine_model": machine_model,
        "power_settings_sha256": stage_core::evidence_v2::sha256_hex(power.as_bytes()),
        "hid_input": hid_input,
    }))
}

fn selftest_verify_provision(
    config: Option<&std::path::Path>,
    stage: &str,
) -> std::result::Result<Value, StageError> {
    #[cfg(not(target_os = "macos"))]
    let _ = config;
    #[cfg(target_os = "macos")]
    {
        use stage_core::helper::HelperOp;
        use stage_engine::platform::AccountProvider as _;
        let roots = stage_engine::roots::EngineRoots::from_env();
        let clock: std::sync::Arc<dyn stage_engine::platform::Clock> =
            std::sync::Arc::new(stage_engine::platform::SystemClock);
        let platform = stage_macos::MacPlatform::from_config_path(config, roots, clock)?;
        let run_root = platform.roots().run_root("selftest-verify")?;
        let ctx = stage_engine::platform::OpContext::new(
            "selftest-verify",
            "selftest-verify",
            stage,
            ModeId::Twin,
            run_root,
        );
        let account = platform.account().verify_account(&ctx)?;
        let mut result = json!({
            "account": account.account,
            "uid": account.uid,
            "verified": account.verified,
        });
        if let Some(tag) = platform.config().golden_home_tag.clone() {
            let op = HelperOp::VerifyGoldenHome {
                account: platform.config().account.clone(),
                uid: platform.config().uid,
                golden_home_tag: tag,
            };
            let verified = platform.helper().invoke_op(&op, Phase::Preflight)?;
            result["golden_home_verified"] = json!(verified.ok);
        }
        Ok(result)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _stage = stage;
        Err(StageError::new(
            ErrorCode::CapabilityModeUnavailable,
            Phase::Preflight,
            "selftest provisioning verification requires the real macOS backend",
        ))
    }
}

fn selftest_evidence_path() -> std::path::PathBuf {
    let evidence_dir = stage_engine::roots::EngineRoots::from_env()
        .evidence_root
        .join("selftest");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    evidence_dir.join(format!(
        "selftest-{}-{}-{nanos}.json",
        crate::setup::now_unix_u64(),
        std::process::id()
    ))
}

fn selftest_persist_evidence(partial: &mut Value) -> std::result::Result<(), StageError> {
    let path = selftest_evidence_path();
    let body = if partial.is_null() {
        json!({
            "schema_version": 1,
            "stage": Value::Null,
            "mode": Value::Null,
            "steps": [],
            "failed_step": "refused",
        })
    } else {
        partial.clone()
    };
    let mut text = serde_json::to_string_pretty(&body).map_err(|error| {
        StageError::new(
            ErrorCode::HarnessInternalError,
            Phase::Report,
            format!("serialize selftest evidence: {error}"),
        )
    })?;
    text.push('\n');
    stage_platform::store::write_atomic_private(&path, text.as_bytes(), 0o600)?;
    if partial.is_object() {
        partial["evidence"] = json!({
            "path": path.to_string_lossy(),
            "kind": "selftest",
        });
    }
    Ok(())
}

fn selftest_failure(cli: &Cli, mode: &str, errors: Vec<StageError>, mut partial: Value) -> i32 {
    if !partial.is_object() {
        partial = json!({
            "schema_version": 1,
            "mode": mode,
            "failed_step": "preflight_refusal",
            "steps": [],
            "errors": errors.iter().map(|error| json!({
                "code": error.code.as_str(),
                "message": error.message,
            })).collect::<Vec<_>>(),
        });
    }
    if let Err(error) = selftest_persist_evidence(&mut partial) {
        partial["evidence_error"] = json!({
            "code": error.code.as_str(),
            "message": error.message,
        });
    }
    let envelope = failure_envelope(
        "stage.selftest",
        Some(mode.to_owned()),
        errors,
        Some(partial),
    );
    print_envelope(cli, &envelope, |_| String::new())
}

fn selftest_preflight_clean(health: &Value) -> std::result::Result<Value, StageError> {
    let result = &health["result"];
    let status_ok = result["status"].as_str() == Some("ok");
    let session_present = result["session"]["present"].as_bool().unwrap_or(false);
    let tainted: Vec<String> = match result["session"]["tainted"].as_array() {
        Some(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        None => Vec::new(),
    };
    let viewer_wanted = result["viewer"]["wanted"].as_bool().unwrap_or(false);
    let viewer_connected = result["viewer"]["connected"].as_bool().unwrap_or(false);
    let viewer_tainted = result["viewer"]["tainted"].as_bool().unwrap_or(false);
    let lease_held = result["host_lease_held"].as_bool().unwrap_or(true);
    let lease_status = result["lease_status"].as_str().unwrap_or("error");
    let pending_recovery = result["pending_recovery_ops"].as_u64().unwrap_or(u64::MIN);
    let stale_locks = result["stale_locks"].as_u64().unwrap_or(u64::MIN);
    let events_ok = result["events_ok"].as_bool().unwrap_or(false);
    let journal_ok = result["journal_ok"].as_bool().unwrap_or(true);
    let engine_ok = result["engine_ok"].as_bool().unwrap_or(true);
    let failed_checks: Vec<Value> = match result["checks"].as_array() {
        Some(checks) => checks
            .iter()
            .filter(|check| check["status"].as_str() == Some("fail"))
            .cloned()
            .collect(),
        None => Vec::new(),
    };
    let clean = status_ok
        && !session_present
        && tainted.is_empty()
        && !viewer_wanted
        && !viewer_connected
        && !viewer_tainted
        && !lease_held
        && lease_status == "ok"
        && pending_recovery == 0
        && stale_locks == 0
        && events_ok
        && journal_ok
        && engine_ok
        && failed_checks.is_empty();
    if clean {
        return Ok(result.clone());
    }
    let (code, message) = if !tainted.is_empty() || viewer_tainted {
        (
            ErrorCode::SessionTainted,
            format!(
                "selftest preflight refused: session is tainted ({})",
                tainted.join(", ")
            ),
        )
    } else if lease_held || lease_status != "ok" || pending_recovery > 0 || stale_locks > 0 {
        (
            ErrorCode::DaemonRecoveryRequired,
            format!(
                "selftest preflight refused: lease/recovery state is not clean (lease_held={lease_held}, lease_status={lease_status}, pending_recovery={pending_recovery}, stale_locks={stale_locks})"
            ),
        )
    } else if session_present || viewer_wanted || viewer_connected {
        (
            ErrorCode::DaemonBusy,
            String::from("selftest preflight refused: a stage session or viewer is still active; run stage down first"),
        )
    } else if !events_ok || !journal_ok || !engine_ok || !failed_checks.is_empty() {
        (
            ErrorCode::DaemonRecoveryRequired,
            String::from("selftest preflight refused: daemon health checks or journal/event storage are unhealthy"),
        )
    } else {
        (
            ErrorCode::DaemonStateStale,
            format!(
                "selftest preflight refused: daemon health status is '{}'",
                result["status"].as_str().unwrap_or("unknown")
            ),
        )
    };
    let mut error = StageError::new(code, Phase::Preflight, message);
    error.details = json!({
        "preflight": {
            "status": result["status"],
            "session_present": session_present,
            "tainted": tainted,
            "viewer_wanted": viewer_wanted,
            "viewer_connected": viewer_connected,
            "lease_held": lease_held,
            "lease_status": lease_status,
            "pending_recovery_ops": pending_recovery,
            "stale_locks": stale_locks,
            "events_ok": events_ok,
            "journal_ok": journal_ok,
            "engine_ok": engine_ok,
            "failed_checks": failed_checks,
        }
    });
    Err(error)
}

fn selftest_record_step(partial: &mut Value, step: Value) {
    if let Some(steps) = partial["steps"].as_array_mut() {
        steps.push(step);
    }
}

pub(crate) fn run_selftest(
    cli: &Cli,
    enable: bool,
    stage_arg: Option<&str>,
    mode_text: &str,
) -> i32 {
    if !enable {
        let mut error = StageError::new(
            ErrorCode::PolicyApprovalRequired,
            Phase::Preflight,
            "lab acceptance selftest is opt-in and refused unless explicitly enabled with --enable-selftest",
        );
        error.details = json!({"requires": "--enable-selftest", "side_effects": true});
        return selftest_failure(cli, mode_text, vec![error], Value::Null);
    }
    let mode = match mode_text.parse::<ModeId>() {
        Ok(mode) => mode,
        Err(error) => {
            return selftest_failure(
                cli,
                mode_text,
                vec![StageError::new(
                    ErrorCode::ConfigModeUnknown,
                    Phase::Parse,
                    error,
                )],
                Value::Null,
            )
        }
    };
    if mode != ModeId::Twin {
        return selftest_failure(
            cli,
            mode_text,
            vec![StageError::new(
                ErrorCode::ConfigModeIncompatibleOption,
                Phase::Plan,
                "lab acceptance selftest exercises the twin mode lifecycle",
            )],
            Value::Null,
        );
    }
    let client = match DaemonClient::connect(cli.socket.as_deref(), cli.owner.as_deref()) {
        Ok(Some(client)) => client,
        Ok(None) => {
            return selftest_failure(
                cli,
                mode_text,
                vec![StageError::new(
                    ErrorCode::DaemonUnavailable,
                    Phase::Preflight,
                    "staged daemon is not reachable; start it before running selftest",
                )],
                Value::Null,
            );
        }
        Err(error) => return selftest_failure(cli, mode_text, vec![error], Value::Null),
    };
    let health = client.call("daemon.health", json!({}));
    if health.get("ok").and_then(Value::as_bool) != Some(true) {
        return selftest_failure(cli, mode_text, daemon_errors(&health), Value::Null);
    }
    let backend_kind = health["result"]["backend_kind"]
        .as_str()
        .unwrap_or("unknown");
    if backend_kind != "macos" {
        return selftest_failure(
            cli,
            mode_text,
            vec![StageError::new(
                ErrorCode::CapabilityModeUnavailable,
                Phase::Preflight,
                format!(
                    "lab acceptance selftest requires the real macOS backend; backend '{backend_kind}' cannot pass for real"
                ),
            )],
            json!({"backend_kind": backend_kind}),
        );
    }
    if let Err(error) = selftest_preflight_clean(&health) {
        return selftest_failure(
            cli,
            mode_text,
            vec![error],
            json!({"backend_kind": backend_kind, "preflight_failed": true}),
        );
    }
    let stage_name = match stage_arg {
        Some(stage) if !stage.trim().is_empty() => stage.to_owned(),
        _ => {
            let cfg = stage_platform::config::load(cli.config.as_deref()).ok();
            match cfg {
                Some(cfg) => cfg.stage.name,
                None => {
                    return selftest_failure(
                        cli,
                        mode_text,
                        vec![StageError::new(
                            ErrorCode::ConfigUsageInvalid,
                            Phase::Plan,
                            "selftest requires --stage or a host config with [stage].name",
                        )],
                        Value::Null,
                    )
                }
            }
        }
    };
    let mut partial = json!({
        "schema_version": 1,
        "backend_kind": backend_kind,
        "stage": stage_name,
        "mode": mode_text,
        "steps": [],
    });
    let provision = match selftest_verify_provision(cli.config.as_deref(), &stage_name) {
        Ok(value) => value,
        Err(error) => {
            partial["failed_step"] = json!("provision_verify");
            return selftest_failure(cli, mode_text, vec![error], partial);
        }
    };
    partial["provision"] = provision.clone();
    selftest_record_step(
        &mut partial,
        json!({"step": "provision_verify", "ok": true}),
    );
    #[cfg(target_os = "macos")]
    let snapshot_before = match selftest_machine_snapshot() {
        Ok(snapshot) => {
            let provisioned_account = provision["account"].as_str().unwrap_or("");
            let provisioned_uid = provision["uid"].as_u64().unwrap_or(u64::MIN);
            let console_uid = snapshot["console_uid"].as_u64().unwrap_or(u64::MIN);
            let console_hash = snapshot["console_account_sha256"].as_str().unwrap_or("");
            if console_uid == provisioned_uid
                || console_hash
                    == stage_core::evidence_v2::sha256_hex(provisioned_account.as_bytes())
            {
                partial["failed_step"] = json!("console_target_refused");
                return selftest_failure(
                    cli,
                    mode_text,
                    vec![StageError::new(
                        ErrorCode::PolicyConsoleUserTarget,
                        Phase::Preflight,
                        "selftest refuses to act on the console user",
                    )],
                    partial,
                );
            }
            partial["console_machine_before"] = snapshot.clone();
            snapshot
        }
        Err(error) => {
            partial["failed_step"] = json!("console_probe");
            return selftest_failure(cli, mode_text, vec![error], partial);
        }
    };
    let up = client.call("stages.up", json!({"stage": stage_name, "mode": mode_text}));
    if up.get("ok").and_then(Value::as_bool) != Some(true)
        || up["result"]["state"].as_str() != Some("ready")
    {
        partial["failed_step"] = json!("up");
        return selftest_failure(cli, mode_text, daemon_errors(&up), partial);
    }
    selftest_record_step(&mut partial, json!({"step": "up", "ok": true}));
    let modes = client.call("modes.list", json!({"mode": mode_text}));
    let display = modes["result"]["modes"]
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry["id"].as_str() == Some(mode_text))
        })
        .and_then(|entry| entry.get("display"))
        .cloned();
    let (width, height) = match display {
        Some(display) => (
            display
                .get("width_pt")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MIN),
            display
                .get("height_pt")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MIN),
        ),
        None => (0, 0),
    };
    if width == 0 || height == 0 {
        let down = client.call("stages.down", json!({"stage": stage_name}));
        let mut errors = vec![StageError::new(
            ErrorCode::HarnessInvariantViolation,
            Phase::Viewer,
            "modes.list did not report display geometry for selftest input coordinates",
        )];
        if down.get("ok").and_then(Value::as_bool) != Some(true) {
            errors.extend(daemon_errors(&down));
        }
        partial["failed_step"] = json!("display");
        return selftest_failure(cli, mode_text, errors, partial);
    }
    let center_x = width / 2;
    let center_y = height / 2;
    let shot = client.call(
        "shots.capture",
        json!({"stage": stage_name, "selector": "selftest"}),
    );
    if shot.get("ok").and_then(Value::as_bool) != Some(true) {
        let down = client.call("stages.down", json!({"stage": stage_name}));
        let mut errors = daemon_errors(&shot);
        if down.get("ok").and_then(Value::as_bool) != Some(true) {
            errors.extend(daemon_errors(&down));
        }
        partial["failed_step"] = json!("shot");
        return selftest_failure(cli, mode_text, errors, partial);
    }
    partial["shot"] = shot["result"].clone();
    selftest_record_step(&mut partial, json!({"step": "shot", "ok": true}));
    let input = client.call(
        "input.click",
        json!({"stage": stage_name, "x": center_x, "y": center_y}),
    );
    if input.get("ok").and_then(Value::as_bool) != Some(true) {
        let down = client.call("stages.down", json!({"stage": stage_name}));
        let mut errors = daemon_errors(&input);
        if down.get("ok").and_then(Value::as_bool) != Some(true) {
            errors.extend(daemon_errors(&down));
        }
        partial["failed_step"] = json!("input");
        return selftest_failure(cli, mode_text, errors, partial);
    }
    partial["input"] = input["result"].clone();
    selftest_record_step(&mut partial, json!({"step": "input", "ok": true}));
    let down = client.call("stages.down", json!({"stage": stage_name}));
    if down.get("ok").and_then(Value::as_bool) != Some(true) {
        partial["failed_step"] = json!("down");
        return selftest_failure(cli, mode_text, daemon_errors(&down), partial);
    }
    partial["down"] = down["result"].clone();
    let down_clean = down["result"]["state"].as_str() == Some("down")
        && down["result"]["cleanup"]["status"].as_str() == Some("clean");
    if !down_clean {
        partial["failed_step"] = json!("cleanup_verify");
        return selftest_failure(
            cli,
            mode_text,
            vec![StageError::new(
                ErrorCode::CleanupIncomplete,
                Phase::Cleanup,
                "stage down did not finish in a verified clean state",
            )],
            partial,
        );
    }
    selftest_record_step(
        &mut partial,
        json!({"step": "down", "ok": true, "cleanup": "clean"}),
    );
    let show = client.call("stages.show", json!({"stage": stage_name}));
    let health_after = client.call("daemon.health", json!({}));
    let clean_baseline = show["result"]["state"].as_str() == Some("down")
        && health_after["result"]["host_lease_held"].as_bool() != Some(true)
        && health_after["result"]["viewer"]["wanted"].as_bool() != Some(true)
        && health_after["result"]["status"].as_str() == Some("ok");
    if !clean_baseline {
        partial["failed_step"] = json!("baseline_verify");
        return selftest_failure(
            cli,
            mode_text,
            vec![StageError::new(
                ErrorCode::CleanupVerificationFailed,
                Phase::Cleanup,
                "selftest baseline verification found residual state",
            )],
            partial,
        );
    }
    #[cfg(target_os = "macos")]
    {
        let snapshot_after = match selftest_machine_snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                partial["failed_step"] = json!("console_probe_after");
                return selftest_failure(cli, mode_text, vec![error], partial);
            }
        };
        partial["console_machine_after"] = snapshot_after.clone();
        if snapshot_after != snapshot_before {
            partial["failed_step"] = json!("console_machine_diff");
            return selftest_failure(
                cli,
                mode_text,
                vec![StageError::new(
                    ErrorCode::CleanupVerificationFailed,
                    Phase::Cleanup,
                    "console or machine-state probes changed across the selftest lifecycle",
                )],
                partial,
            );
        }
        partial["console_machine_clean"] = json!(true);
    }
    partial["verified_clean_baseline"] = json!(true);
    partial["health"] = health_after["result"].clone();
    if let Err(error) = selftest_persist_evidence(&mut partial) {
        return selftest_failure(
            cli,
            mode_text,
            vec![StageError::new(
                ErrorCode::HostEvidenceWriteFailed,
                Phase::Report,
                format!("write selftest evidence: {}", error.message),
            )],
            partial,
        );
    }
    let envelope = ErrorEnvelope::success(
        deterministic_ctx("stage.selftest", Some(mode_text.to_owned())),
        partial,
        CleanupReport::not_required(),
    );
    print_envelope(cli, &envelope, |value| {
        format!(
            "selftest ok: stage={} mode={} clean_baseline={} evidence={}",
            value["stage"].as_str().unwrap_or("-"),
            value["mode"].as_str().unwrap_or("-"),
            value["verified_clean_baseline"] == true,
            value["evidence"]["path"].as_str().unwrap_or("-")
        )
    })
}
