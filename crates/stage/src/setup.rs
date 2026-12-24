use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use stage_core::error::{CleanupReport, ErrorCode, ErrorEnvelope, Phase, StageError};
use stage_macos::ProcessRunner;

use super::{Cli, SetupCmd};
use crate::{deterministic_ctx, failure_envelope, now, print_envelope};
fn setup_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Plan, message)
}

pub(crate) fn now_unix_u64() -> u64 {
    now().max(0) as u64
}

pub(crate) fn setup_runner() -> stage_macos::SystemProcessRunner {
    let clock: std::sync::Arc<dyn stage_engine::platform::Clock> =
        std::sync::Arc::new(stage_engine::platform::SystemClock);
    stage_macos::SystemProcessRunner::new(clock)
}

#[expect(clippy::result_large_err, reason = "stage error envelope is shared")]
fn plan_value(plan: &stage_macos::SetupPlan) -> std::result::Result<Value, StageError> {
    serde_json::to_value(plan).map_err(|error| {
        setup_error(
            ErrorCode::HarnessInternalError,
            format!("serialize setup plan: {error}"),
        )
    })
}

fn default_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

#[expect(clippy::result_large_err, reason = "stage error envelope is shared")]
fn setup_account_inputs(
    cli: &Cli,
    action: &SetupCmd,
) -> std::result::Result<(stage_macos::AccountPlanInputs, PathBuf), StageError> {
    let SetupCmd::Account {
        account,
        uid,
        full_name,
        profile_hash,
        golden_tag,
        disable_label,
        uninstall,
        rollback,
        ..
    } = action
    else {
        return Err(setup_error(
            ErrorCode::HarnessInternalError,
            "account inputs requested for non-account setup",
        ));
    };
    let explicit_config = cli.config.is_some() || std::env::var_os("STAGE_CONFIG").is_some();
    let config = match stage_platform::config::load(cli.config.as_deref()) {
        Ok(cfg) => Some(cfg),
        Err(_) if !explicit_config => None,
        Err(error) => {
            return Err(setup_error(
                ErrorCode::ConfigInvalidToml,
                format!("load host config: {error}"),
            ))
        }
    };
    let account_name = account
        .clone()
        .or_else(|| config.as_ref().map(|cfg| cfg.stage.account.clone()))
        .ok_or_else(|| {
            setup_error(
                ErrorCode::ConfigUsageInvalid,
                "stage setup account requires --account or a host config with [stage].account",
            )
        })?;
    let account_uid = uid
        .or_else(|| config.as_ref().map(|cfg| cfg.stage.uid))
        .ok_or_else(|| {
            setup_error(
                ErrorCode::ConfigUsageInvalid,
                "stage setup account requires --uid or a host config with [stage].uid",
            )
        })?;
    let profile = profile_hash
        .clone()
        .or_else(|| {
            config
                .as_ref()
                .and_then(|cfg| cfg.stage.profile_hash.clone())
        })
        .unwrap_or_else(|| format!("stage-default-{account_uid}"));
    let golden = golden_tag
        .clone()
        .or_else(|| {
            config
                .as_ref()
                .and_then(|cfg| cfg.stage.golden_home_tag.clone())
        })
        .unwrap_or_else(|| format!("golden-{profile}"));
    let labels = if disable_label.is_empty() {
        config
            .as_ref()
            .map(|cfg| cfg.stage.prelogin_disable_labels.clone())
            .unwrap_or_default()
    } else {
        disable_label.clone()
    };
    let console = {
        let runner = setup_runner();
        let observed = stage_macos::console::probe_console_identity(&runner).map_err(|error| {
            setup_error(
                error.code,
                format!(
                    "console identity must be observed before account provisioning: {}",
                    error.message
                ),
            )
        })?;
        Some(observed)
    };
    let helper_binary = config
        .as_ref()
        .and_then(|cfg| cfg.stage.helper_bin.as_deref())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(stage_macos::DEFAULT_HELPER_BIN));
    let helper_socket = helper_binary.with_file_name("helper.sock");
    let plan_action = if *uninstall {
        stage_macos::plan::PlanAction::Uninstall
    } else if *rollback {
        stage_macos::plan::PlanAction::Rollback
    } else {
        stage_macos::plan::PlanAction::Setup
    };
    let inputs = stage_macos::AccountPlanInputs {
        account: account_name.clone(),
        uid: account_uid,
        full_name: full_name
            .clone()
            .unwrap_or_else(|| format!("Stage Account {account_name}")),
        profile_hash: profile.clone(),
        golden_home_tag: golden.clone(),
        prelogin_disable_labels: labels,
        console,
        helper_binary: helper_binary.clone(),
        now_unix: now_unix_u64(),
        action: plan_action,
    };
    Ok((inputs, helper_socket))
}

#[expect(clippy::result_large_err, reason = "stage error envelope is shared")]
fn execute_helper_plans(
    plan: &stage_macos::SetupPlan,
    helper_socket: &Path,
) -> std::result::Result<Vec<Value>, StageError> {
    use std::io::{BufRead as _, IsTerminal as _, Write as _};
    let mut results = Vec::new();
    for helper_plan in &plan.helper_plans {
        let op = &helper_plan.op;
        let approval_id = if helper_plan.requires_approval {
            let preview = stage_macos::helper_channel_plan(helper_socket, op, 30_000)?;
            if !preview.ok {
                let code = preview
                    .code
                    .as_deref()
                    .and_then(ErrorCode::from_code)
                    .unwrap_or(ErrorCode::PolicyHelperOpUnapproved);
                return Err(setup_error(
                    code,
                    preview
                        .error
                        .unwrap_or_else(|| String::from("helper channel plan failed")),
                ));
            }
            let phrase = preview.confirmation_phrase.ok_or_else(|| {
                setup_error(
                    ErrorCode::HarnessInvariantViolation,
                    "helper plan omitted the human confirmation phrase",
                )
            })?;
            if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
                return Err(setup_error(
                    ErrorCode::PolicyApprovalRequired,
                    "this helper operation requires human TTY confirmation; run `stage setup account` on a local terminal",
                ));
            }
            println!(
                "Human confirmation required for {}:\n  type exactly: {phrase}",
                helper_plan.summary
            );
            let mut line = String::new();
            std::io::stdout().flush().map_err(|error| {
                setup_error(
                    ErrorCode::HostIoError,
                    format!("flush confirmation prompt: {error}"),
                )
            })?;
            std::io::stdin()
                .lock()
                .read_line(&mut line)
                .map_err(|error| {
                    setup_error(
                        ErrorCode::HostIoError,
                        format!("read human confirmation: {error}"),
                    )
                })?;
            if line.trim() != phrase {
                return Err(setup_error(
                    ErrorCode::PolicyApprovalDenied,
                    "human confirmation phrase did not match; refusing privileged helper operation",
                ));
            }
            let approved =
                stage_macos::helper_channel_approve(helper_socket, op, 300, line.trim(), 30_000)?;
            if !approved.ok {
                let code = approved
                    .code
                    .as_deref()
                    .and_then(ErrorCode::from_code)
                    .unwrap_or(ErrorCode::PolicyApprovalDenied);
                return Err(setup_error(
                    code,
                    approved
                        .error
                        .unwrap_or_else(|| String::from("helper channel approval failed")),
                ));
            }
            approved.approval_id
        } else {
            None
        };
        let response =
            stage_macos::helper_channel_execute(helper_socket, op, approval_id.as_deref(), 30_000)?;
        if !response.ok {
            let code = response
                .code
                .as_deref()
                .and_then(ErrorCode::from_code)
                .unwrap_or(ErrorCode::PolicyHelperOpUnapproved);
            let message = response
                .error
                .unwrap_or_else(|| String::from("helper channel operation failed"));
            let mut error = setup_error(code, message.clone());
            error.details = json!({
                "operation": stage_core::helper::helper_op_kind(op),
                "helper_message": message,
            });
            return Err(error);
        }
        let receipt = response.receipt.ok_or_else(|| {
            setup_error(
                ErrorCode::HarnessInvariantViolation,
                "helper channel execute response is missing a receipt",
            )
        })?;
        if !receipt.executed || !receipt.verified {
            return Err(setup_error(
                ErrorCode::HarnessInvariantViolation,
                "helper channel receipt is not verified/executed",
            ));
        }
        results.push(
            serde_json::to_value(&receipt).unwrap_or_else(
                |_| json!({"detail": receipt.detail, "executed": receipt.executed}),
            ),
        );
    }
    Ok(results)
}

fn output_error(step_id: &str, output: &stage_macos::CommandOutput) -> StageError {
    setup_error(
        ErrorCode::HostCommandFailed,
        format!(
            "setup step {step_id} failed (exit {:?}): {}",
            output.exit_code,
            output.stderr.trim()
        ),
    )
}

#[expect(clippy::result_large_err, reason = "shared Stage error envelope")]
fn verify_absent_path(path: &Path, what: &str) -> std::result::Result<(), StageError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(setup_error(
            ErrorCode::CleanupIncomplete,
            format!("{what} {} is still present after removal", path.display()),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(setup_error(
            ErrorCode::HostIoError,
            format!("stat {what} {}: {error}", path.display()),
        )),
    }
}

fn already_absent_output(output: &stage_macos::CommandOutput) -> bool {
    let combined = format!("{}\n{}", output.stdout, output.stderr);
    combined.contains("Could not find service")
        || combined.contains("No such process")
        || combined.contains("service not found")
        || combined.contains("not loaded")
        || combined.contains("Could not find specified service")
}

#[expect(clippy::result_large_err, reason = "shared Stage error envelope")]
fn run_daemon_step(
    step: &stage_macos::SetupPlanStep,
    runner: &dyn ProcessRunner,
    uid: u32,
) -> std::result::Result<Value, StageError> {
    match step.action.as_str() {
        "write-file" => {
            let path = step.files.first().ok_or_else(|| {
                setup_error(
                    ErrorCode::HarnessInvariantViolation,
                    format!("write-file step {} has no target file", step.id),
                )
            })?;
            let contents = step.file_contents.as_deref().ok_or_else(|| {
                setup_error(
                    ErrorCode::HarnessInvariantViolation,
                    format!("write-file step {} has no planned contents", step.id),
                )
            })?;
            let mode_text = step.mode.as_deref().ok_or_else(|| {
                setup_error(
                    ErrorCode::HarnessInvariantViolation,
                    format!("write-file step {} has no planned mode", step.id),
                )
            })?;
            let mode =
                u32::from_str_radix(mode_text.trim_start_matches("0o"), 8).map_err(|_| {
                    setup_error(
                        ErrorCode::ConfigUsageInvalid,
                        format!("invalid planned file mode '{mode_text}'"),
                    )
                })?;
            let path = PathBuf::from(path);
            stage_platform::store::write_atomic_user_with_mode(&path, contents.as_bytes(), mode)?;
            let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
                setup_error(
                    ErrorCode::HostIoError,
                    format!("stat written {}: {error}", path.display()),
                )
            })?;
            use std::os::unix::fs::PermissionsExt;
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.permissions().mode() & 0o777 != mode & 0o777
            {
                return Err(setup_error(
                    ErrorCode::HarnessInvariantViolation,
                    format!(
                        "written file {} did not match planned regular mode {mode:04o}",
                        path.display()
                    ),
                ));
            }
            let read_back = std::fs::read_to_string(&path).map_err(|error| {
                setup_error(
                    ErrorCode::HostIoError,
                    format!("read written {}: {error}", path.display()),
                )
            })?;
            if read_back != contents {
                return Err(setup_error(
                    ErrorCode::HarnessInvariantViolation,
                    format!(
                        "written file {} contents changed after write",
                        path.display()
                    ),
                ));
            }
            Ok(json!({
                "id": step.id,
                "action": "write-file",
                "ok": true,
                "verified": true,
                "file": path.display().to_string(),
                "mode": format!("{mode:04o}"),
                "sha256": stage_core::evidence_v2::sha256_hex(contents.as_bytes()),
            }))
        }
        "remove-file" => {
            let mut removed = Vec::new();
            for file in &step.files {
                let path = PathBuf::from(file);
                stage_platform::store::remove_file_if_exists(&path)?;
                verify_absent_path(&path, "file")?;
                removed.push(path.display().to_string());
            }
            Ok(json!({
                "id": step.id,
                "action": "remove-file",
                "ok": true,
                "verified": true,
                "removed": removed,
            }))
        }
        "command" => {
            let output = runner.run(&step.argv, 15_000)?;
            if !output.success {
                return Err(output_error(&step.id, &output));
            }
            Ok(json!({
                "id": step.id,
                "action": "command",
                "ok": true,
                "verified": true,
                "argv": step.argv,
                "exit_code": output.exit_code,
            }))
        }
        "verify-socket" => {
            let output = runner.run(&step.argv, 15_000)?;
            if !output.success {
                return Err(output_error(&step.id, &output));
            }
            let socket = step.files.first().ok_or_else(|| {
                setup_error(
                    ErrorCode::HarnessInvariantViolation,
                    "verify-socket step has no socket path",
                )
            })?;
            let identity =
                stage_platform::unix::socket_identity(Path::new(socket))?.ok_or_else(|| {
                    setup_error(
                        ErrorCode::HarnessInvariantViolation,
                        format!("daemon socket {socket} was not observed after bootstrap"),
                    )
                })?;
            if identity.uid != uid {
                return Err(setup_error(
                    ErrorCode::PolicyPeerDenied,
                    format!(
                        "daemon socket {socket} is owned by uid {}, expected {uid}",
                        identity.uid
                    ),
                ));
            }
            Ok(json!({
                "id": step.id,
                "action": "verify-socket",
                "ok": true,
                "verified": true,
                "exit_code": output.exit_code,
                "socket": socket,
                "socket_uid": identity.uid,
                "socket_ino": identity.ino,
            }))
        }
        "verify-absent" => {
            let output = runner.run(&step.argv, 15_000)?;
            if output.success {
                return Err(setup_error(
                    ErrorCode::CleanupIncomplete,
                    format!("launchd label is still loaded for step {}", step.id),
                ));
            }
            for file in &step.files {
                verify_absent_path(Path::new(file), "artifact")?;
            }
            Ok(json!({
                "id": step.id,
                "action": "verify-absent",
                "ok": true,
                "verified": true,
                "label_loaded": false,
                "argv": step.argv,
            }))
        }
        other => Err(setup_error(
            ErrorCode::HarnessInvariantViolation,
            format!("unknown setup plan step action '{other}'"),
        )),
    }
}

fn rollback_daemon_setup(
    label: &str,
    uid: u32,
    plist: &Path,
    socket: &Path,
    runner: &dyn ProcessRunner,
) -> Vec<String> {
    let mut errors = Vec::new();
    let bootout = vec![
        String::from("/bin/launchctl"),
        String::from("bootout"),
        format!("gui/{uid}/{label}"),
    ];
    match runner.run(&bootout, 15_000) {
        Ok(output) if output.success || already_absent_output(&output) => {}
        Ok(output) => errors.push(format!(
            "bootout failed (exit {:?}): {}",
            output.exit_code,
            output.stderr.trim()
        )),
        Err(error) => errors.push(format!("bootout failed: {}", error.message)),
    }
    for (path, what) in [(plist, "launch agent plist"), (socket, "daemon socket")] {
        if let Err(error) = stage_platform::store::remove_file_if_exists(path) {
            errors.push(format!("remove {what}: {}", error.message));
        }
        if let Err(error) = verify_absent_path(path, what) {
            errors.push(error.message);
        }
    }
    let print = vec![
        String::from("/bin/launchctl"),
        String::from("print"),
        format!("gui/{uid}/{label}"),
    ];
    match runner.run(&print, 15_000) {
        Ok(output) if !output.success || already_absent_output(&output) => {}
        Ok(_) => errors.push(format!(
            "launchd label {label} is still loaded after rollback"
        )),
        Err(error) => errors.push(format!("verify label absent: {}", error.message)),
    }
    errors
}

#[expect(clippy::result_large_err, reason = "shared Stage error envelope")]
fn run_setup_action(cli: &Cli, action: &SetupCmd) -> std::result::Result<Value, StageError> {
    let dry_run = match action {
        SetupCmd::Daemon { plan, dry_run, .. } | SetupCmd::Account { plan, dry_run, .. } => {
            *plan || *dry_run
        }
    };
    match action {
        SetupCmd::Daemon {
            uninstall,
            rollback,
            label,
            backend,
            program,
            socket,
            launch_agents_dir,
            ..
        } => {
            if *uninstall && *rollback {
                return Err(setup_error(
                    ErrorCode::ConfigOptionConflict,
                    "--uninstall and --rollback cannot be combined",
                ));
            }
            let home = default_home_dir().ok_or_else(|| {
                setup_error(
                    ErrorCode::ConfigUsageInvalid,
                    "HOME is required to resolve the per-user LaunchAgents directory",
                )
            })?;
            let program_path = program.clone().unwrap_or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(|dir| dir.join("staged")))
                    .unwrap_or_else(|| PathBuf::from("staged"))
            });
            let agents_dir = launch_agents_dir
                .clone()
                .unwrap_or_else(|| home.join("Library/LaunchAgents"));
            let inputs = stage_macos::DaemonPlanInputs {
                label: label
                    .clone()
                    .unwrap_or_else(|| String::from("io.stage.staged")),
                backend: backend.clone().unwrap_or_else(|| String::from("macos")),
                program: program_path,
                socket: socket
                    .clone()
                    .unwrap_or_else(stage_platform::paths::default_socket_path),
                launch_agents_dir: agents_dir.clone(),
                logs_dir: stage_engine::roots::EngineRoots::from_env()
                    .state_root
                    .join("logs"),
                uid: stage_platform::unix::current_uid()?,
                action: if *uninstall {
                    stage_macos::plan::PlanAction::Uninstall
                } else if *rollback {
                    stage_macos::plan::PlanAction::Rollback
                } else {
                    stage_macos::plan::PlanAction::Setup
                },
            };
            let plan = stage_macos::plan_daemon_setup(&inputs)?;
            if dry_run {
                return plan_value(&plan);
            }
            if !cfg!(target_os = "macos") {
                return Err(setup_error(
                    ErrorCode::CapabilityModeUnavailable,
                    "stage setup daemon executes on macOS only; use --plan for a dry-run plan",
                ));
            }
            let plist_path = agents_dir.join(format!("{}.plist", inputs.label));
            let runner = setup_runner();
            let mut completed = Vec::new();
            let mut first_error: Option<StageError> = None;
            for step in &plan.steps {
                match run_daemon_step(step, &runner, inputs.uid) {
                    Ok(receipt) => completed.push(receipt),
                    Err(error) => {
                        if matches!(inputs.action, stage_macos::plan::PlanAction::Setup) {
                            let rollback = rollback_daemon_setup(
                                &inputs.label,
                                inputs.uid,
                                &plist_path,
                                &inputs.socket,
                                &runner,
                            );
                            if rollback.is_empty() {
                                let mut error = error;
                                error.details["rollback"] = json!("completed");
                                return Err(error);
                            }
                            let mut combined = setup_error(
                                ErrorCode::CleanupIncomplete,
                                format!(
                                    "{}; rollback incomplete: {}",
                                    error.message,
                                    rollback.join("; ")
                                ),
                            );
                            combined.details = json!({
                                "primary_code": error.code.as_str(),
                                "rollback_errors": rollback,
                            });
                            return Err(combined);
                        }
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
            if let Some(error) = first_error {
                return Err(error);
            }
            let receipts = completed.clone();
            Ok(json!({
                "plan": plan,
                "executed": true,
                "completed_steps": completed,
                "receipts": receipts,
            }))
        }
        SetupCmd::Account {
            uninstall,
            rollback,
            ..
        } => {
            if *uninstall && *rollback {
                return Err(setup_error(
                    ErrorCode::ConfigOptionConflict,
                    "--uninstall and --rollback cannot be combined",
                ));
            }
            let (inputs, helper_socket) = setup_account_inputs(cli, action)?;
            let plan = stage_macos::plan_account_setup(&inputs)?;
            if dry_run {
                return plan_value(&plan);
            }
            if !cfg!(target_os = "macos") {
                return Err(setup_error(
                    ErrorCode::CapabilityModeUnavailable,
                    "stage setup account executes on macOS only; use --plan for a dry-run plan",
                ));
            }
            let helper_results = match execute_helper_plans(&plan, &helper_socket) {
                Ok(results) => results,
                Err(error) => {
                    if matches!(inputs.action, stage_macos::plan::PlanAction::Setup) {
                        let mut rollback_inputs = inputs.clone();
                        rollback_inputs.action = stage_macos::plan::PlanAction::Rollback;
                        match stage_macos::plan_account_setup(&rollback_inputs) {
                            Ok(rollback_plan) => {
                                match execute_helper_plans(&rollback_plan, &helper_socket) {
                                    Ok(rollback_receipts) => {
                                        let mut failed = error;
                                        failed.details["rollback"] = json!("completed");
                                        failed.details["rollback_receipts"] =
                                            json!(rollback_receipts);
                                        return Err(failed);
                                    }
                                    Err(rollback_error) => {
                                        let mut combined = setup_error(
                                            ErrorCode::CleanupIncomplete,
                                            format!(
                                                "{}; rollback incomplete: {}",
                                                error.message, rollback_error.message
                                            ),
                                        );
                                        combined.details = json!({
                                            "primary_code": error.code.as_str(),
                                            "rollback_code": rollback_error.code.as_str(),
                                            "rollback_error": rollback_error.message,
                                        });
                                        return Err(combined);
                                    }
                                }
                            }
                            Err(plan_error) => {
                                let mut combined = setup_error(
                                    ErrorCode::CleanupIncomplete,
                                    format!(
                                        "{}; rollback plan failed: {}",
                                        error.message, plan_error.message
                                    ),
                                );
                                combined.details = json!({
                                    "primary_code": error.code.as_str(),
                                    "rollback_code": plan_error.code.as_str(),
                                });
                                return Err(combined);
                            }
                        }
                    }
                    return Err(error);
                }
            };
            Ok(json!({
                "plan": plan,
                "executed": true,
                "helper_results": helper_results,
                "receipts": helper_results,
            }))
        }
    }
}

pub(crate) fn cmd_setup(cli: &Cli, action: &SetupCmd) -> i32 {
    match run_setup_action(cli, action) {
        Ok(result) => {
            let envelope = ErrorEnvelope::success(
                deterministic_ctx("stage.setup", None),
                result,
                CleanupReport::not_required(),
            );
            print_envelope(cli, &envelope, |value| {
                let kind = value["kind"].as_str().unwrap_or("setup");
                let action = value["action"].as_str().unwrap_or("setup");
                let steps = value["steps"].as_array().map(Vec::len).unwrap_or(0);
                format!("{kind} {action} plan: {steps} step(s)")
            })
        }
        Err(error) => {
            let envelope = failure_envelope("stage.setup", None, vec![error], None);
            print_envelope(cli, &envelope, |_| String::new())
        }
    }
}
