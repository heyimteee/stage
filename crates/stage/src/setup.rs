use serde_json::{json, Value};
use stage_macos::ProcessRunner;
use std::path::{Path, PathBuf};

use stage_core::error::{CleanupReport, ErrorCode, ErrorEnvelope, Phase, StageError};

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
        match config.as_ref() {
            Some(cfg) => cfg.stage.prelogin_disable_labels.clone(),
            None => Vec::new(),
        }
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
        "ensure-private-dir" => {
            for file in &step.files {
                stage_platform::store::ensure_private_dir(&PathBuf::from(file))?;
            }
            Ok(json!({
                "id": step.id,
                "action": "ensure-private-dir",
                "ok": true,
                "verified": true,
                "dirs": step.files,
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

#[derive(Debug, Clone)]
struct PriorDaemonConfig {
    plist: Option<(Vec<u8>, u32)>,
    socket_existed: bool,
    out_log_existed: bool,
    err_log_existed: bool,
    loaded_before: bool,
}

fn path_existed_nofollow(path: &Path, label: &str) -> std::result::Result<bool, StageError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(setup_error(
            ErrorCode::HostIoError,
            format!(
                "unable to inspect prior {label} {}: {error}",
                path.display()
            ),
        )),
    }
}

fn capture_prior_daemon_config(
    label: &str,
    uid: u32,
    plist: &Path,
    socket: &Path,
    logs_dir: &Path,
    runner: &dyn ProcessRunner,
) -> std::result::Result<PriorDaemonConfig, StageError> {
    let plist_data = match std::fs::symlink_metadata(plist) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(setup_error(
                    ErrorCode::HostIoError,
                    format!(
                        "prior LaunchAgent plist {} must be a regular file",
                        plist.display()
                    ),
                ));
            }
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                metadata.permissions().mode() & 0o777
            };
            #[cfg(not(unix))]
            let mode = {
                let _ = metadata;
                0o644
            };
            let bytes = std::fs::read(plist).map_err(|error| {
                setup_error(
                    ErrorCode::HostIoError,
                    format!("read prior LaunchAgent plist {}: {error}", plist.display()),
                )
            })?;
            Some((bytes, mode))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(setup_error(
                ErrorCode::HostIoError,
                format!("stat prior LaunchAgent plist {}: {error}", plist.display()),
            ))
        }
    };
    let socket_existed = path_existed_nofollow(socket, "daemon socket")?;
    let out_log_existed =
        path_existed_nofollow(&logs_dir.join("staged.out.log"), "daemon stdout log")?;
    let err_log_existed =
        path_existed_nofollow(&logs_dir.join("staged.err.log"), "daemon stderr log")?;
    let print_argv = [
        String::from("/bin/launchctl"),
        String::from("print"),
        format!("gui/{uid}/{label}"),
    ];
    let loaded_before = match runner.run(&print_argv, 5_000) {
        Ok(output) if output.success => true,
        Ok(output) if already_absent_output(&output) => false,
        Ok(output) => {
            return Err(setup_error(
                ErrorCode::HostCommandFailed,
                format!(
                    "unable to observe launchd label gui/{uid}/{label} (exit {:?}): {}",
                    output.exit_code,
                    output.stderr.trim()
                ),
            ))
        }
        Err(error) => {
            return Err(setup_error(
                error.code,
                format!(
                    "unable to observe launchd label gui/{uid}/{label}: {}",
                    error.message
                ),
            ))
        }
    };
    Ok(PriorDaemonConfig {
        plist: plist_data,
        socket_existed,
        out_log_existed,
        err_log_existed,
        loaded_before,
    })
}

struct DaemonRollbackTarget<'a> {
    label: &'a str,
    uid: u32,
    plist: &'a Path,
    socket: &'a Path,
    logs_dir: &'a Path,
}

fn rollback_daemon_setup(
    target: &DaemonRollbackTarget<'_>,
    runner: &dyn ProcessRunner,
    prior: &PriorDaemonConfig,
    bootstrapped: bool,
) -> Vec<String> {
    let DaemonRollbackTarget {
        label,
        uid,
        plist,
        socket,
        logs_dir,
    } = *target;
    let mut errors = Vec::new();
    if bootstrapped || prior.loaded_before {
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
    }
    match &prior.plist {
        Some((bytes, mode)) => {
            if let Err(error) =
                stage_platform::store::write_atomic_user_with_mode(plist, bytes, *mode)
            {
                errors.push(format!(
                    "restore prior LaunchAgent plist: {}",
                    error.message
                ));
            }
            if prior.loaded_before {
                let bootstrap = vec![
                    String::from("/bin/launchctl"),
                    String::from("bootstrap"),
                    format!("gui/{uid}"),
                    plist.to_string_lossy().into_owned(),
                ];
                match runner.run(&bootstrap, 15_000) {
                    Ok(output) if output.success || already_absent_output(&output) => {}
                    Ok(output) => errors.push(format!(
                        "restore prior LaunchAgent bootstrap failed (exit {:?}): {}",
                        output.exit_code,
                        output.stderr.trim()
                    )),
                    Err(error) => errors.push(format!(
                        "restore prior LaunchAgent bootstrap failed: {}",
                        error.message
                    )),
                }
                let print = vec![
                    String::from("/bin/launchctl"),
                    String::from("print"),
                    format!("gui/{uid}/{label}"),
                ];
                match runner.run(&print, 15_000) {
                    Ok(output) if output.success => {}
                    Ok(_) => errors.push(format!(
                        "prior LaunchAgent {label} is not loaded after rollback restore"
                    )),
                    Err(error) => {
                        errors.push(format!("verify prior label loaded: {}", error.message))
                    }
                }
            }
        }
        None => {
            if let Err(error) = stage_platform::store::remove_file_if_exists(plist) {
                errors.push(format!("remove launch agent plist: {}", error.message));
            }
            if let Err(error) = verify_absent_path(plist, "launch agent plist") {
                errors.push(error.message.clone());
            }
        }
    }
    if !prior.socket_existed {
        if let Err(error) = stage_platform::store::remove_file_if_exists(socket) {
            errors.push(format!("remove daemon socket: {}", error.message));
        }
        if let Err(error) = verify_absent_path(socket, "daemon socket") {
            errors.push(error.message.clone());
        }
    }
    for (existed, name) in [
        (prior.out_log_existed, "staged.out.log"),
        (prior.err_log_existed, "staged.err.log"),
    ] {
        if !existed {
            let log_path = logs_dir.join(name);
            if let Err(error) = stage_platform::store::remove_file_if_exists(&log_path) {
                errors.push(format!("remove daemon log {name}: {}", error.message));
            }
            if let Err(error) = verify_absent_path(&log_path, name) {
                errors.push(error.message.clone());
            }
        }
    }
    if prior.plist.is_none() {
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
    }
    errors
}

fn execute_helper_plans(
    plan: &stage_macos::SetupPlan,
    helper_socket: &Path,
) -> std::result::Result<Vec<Value>, StageError> {
    let installer_path = helper_socket.with_file_name("stage-install");
    let mut results = Vec::new();
    for helper_plan in &plan.helper_plans {
        let op = &helper_plan.op;
        if helper_plan.requires_approval {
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
            let digest = preview.approval_digest.ok_or_else(|| {
                setup_error(
                    ErrorCode::HarnessInvariantViolation,
                    "helper plan omitted the approval digest for a high-risk operation",
                )
            })?;
            let approval_request = preview.approval_request.ok_or_else(|| {
                setup_error(
                    ErrorCode::HarnessInvariantViolation,
                    "helper plan omitted the human-readable approval request for a high-risk operation",
                )
            })?;
            if approval_request.digest != digest
                || approval_request.policy_digest != stage_core::helper::helper_policy_digest()
                || approval_request.op != *op
            {
                return Err(setup_error(
                    ErrorCode::PolicyHelperIdentityMismatch,
                    "helper approval request is not bound to the planned operation and current policy",
                ));
            }
            println!("{}", approval_request.render_summary());
            println!(
                "Approve from a local TTY (owner password + typed digest confirmation):\n  sudo {} approve {digest}",
                stage_core::shellquote::quote_arg(&installer_path.display().to_string())
            );
            let status = std::process::Command::new("/usr/bin/sudo")
                .arg(&installer_path)
                .arg("approve")
                .arg(&digest)
                .status()
                .map_err(|error| {
                    setup_error(
                        ErrorCode::HostCommandFailed,
                        format!("run sudo stage-install approve: {error}"),
                    )
                })?;
            if !status.success() {
                return Err(setup_error(
                    ErrorCode::PolicyApprovalDenied,
                    "owner password approval via sudo stage-install approve was refused or failed",
                ));
            }
        }
        let response = stage_macos::helper_channel_execute(helper_socket, op, 30_000)?;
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
                config: {
                    let path = cli
                        .config
                        .clone()
                        .unwrap_or_else(stage_platform::config::default_path);
                    if path.is_absolute() {
                        path
                    } else {
                        std::env::current_dir()
                            .map_err(|error| {
                                setup_error(
                                    ErrorCode::HostIoError,
                                    format!("resolve current directory for --config: {error}"),
                                )
                            })?
                            .join(path)
                    }
                },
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
            let prior = if matches!(inputs.action, stage_macos::plan::PlanAction::Setup) {
                Some(capture_prior_daemon_config(
                    &inputs.label,
                    inputs.uid,
                    &plist_path,
                    &inputs.socket,
                    &inputs.logs_dir,
                    &runner,
                )?)
            } else {
                None
            };
            let mut bootstrapped = false;
            let mut completed = Vec::new();
            let mut first_error: Option<StageError> = None;
            for step in &plan.steps {
                match run_daemon_step(step, &runner, inputs.uid) {
                    Ok(receipt) => {
                        if step.id == "bootstrap" {
                            bootstrapped = true;
                        }
                        completed.push(receipt)
                    }
                    Err(error) => {
                        if matches!(inputs.action, stage_macos::plan::PlanAction::Setup) {
                            let Some(prior_config) = prior.as_ref() else {
                                return Err(setup_error(
                                    ErrorCode::HarnessInvariantViolation,
                                    "prior daemon configuration was not captured before setup",
                                ));
                            };
                            let rollback = rollback_daemon_setup(
                                &DaemonRollbackTarget {
                                    label: &inputs.label,
                                    uid: inputs.uid,
                                    plist: &plist_path,
                                    socket: &inputs.socket,
                                    logs_dir: &inputs.logs_dir,
                                },
                                &runner,
                                prior_config,
                                bootstrapped,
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
                let steps = value["steps"].as_array().map_or(0, Vec::len);
                format!("{kind} {action} plan: {steps} step(s)")
            })
        }
        Err(error) => {
            let envelope = failure_envelope("stage.setup", None, vec![error], None);
            print_envelope(cli, &envelope, |_| String::new())
        }
    }
}

#[cfg(test)]
mod setup_tests {
    use super::*;
    use std::sync::Mutex;

    struct RecordingRunner {
        calls: Mutex<Vec<Vec<String>>>,
        loaded: Mutex<bool>,
    }

    impl ProcessRunner for RecordingRunner {
        fn run(
            &self,
            argv: &[String],
            _timeout_ms: u64,
        ) -> std::result::Result<stage_macos::CommandOutput, StageError> {
            self.calls.lock().unwrap().push(argv.to_vec());
            let flag = argv.get(1).map(String::as_str).unwrap_or("");
            if flag == "print" {
                let loaded = *self.loaded.lock().unwrap();
                return Ok(if loaded {
                    stage_macos::CommandOutput::succeed("state = running\n")
                } else {
                    stage_macos::CommandOutput::fail(113, "Could not find service\n")
                });
            }
            if flag == "bootout" {
                *self.loaded.lock().unwrap() = false;
                return Ok(stage_macos::CommandOutput::succeed(""));
            }
            if flag == "bootstrap" {
                *self.loaded.lock().unwrap() = true;
                return Ok(stage_macos::CommandOutput::succeed(""));
            }
            Ok(stage_macos::CommandOutput::succeed(""))
        }
    }

    #[test]
    fn rollback_of_daemon_refresh_restores_prior_plist_socket_and_loaded_label() {
        let root = std::env::temp_dir().join(format!(
            "stage-setup-rollback-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let uid = stage_platform::unix::current_uid().unwrap();
        stage_platform::store::create_private_dir_checked(&root, uid).unwrap();
        let plist = root.join("io.stage.staged.plist");
        let socket = root.join("control.sock");
        let prior_bytes = b"<plist>prior-config</plist>\n";
        stage_platform::store::write_atomic_user_with_mode(&plist, prior_bytes, 0o644).unwrap();
        stage_platform::store::write_atomic_user_with_mode(&socket, b"prior-socket", 0o600)
            .unwrap();
        let runner = RecordingRunner {
            calls: Mutex::new(Vec::new()),
            loaded: Mutex::new(true),
        };
        let logs_dir = root.join("logs");
        let prior = capture_prior_daemon_config(
            "io.stage.staged",
            501,
            &plist,
            &socket,
            &logs_dir,
            &runner,
        )
        .expect("capture prior config");
        assert!(prior.loaded_before);
        assert!(prior.socket_existed);
        assert!(!prior.out_log_existed);
        assert!(!prior.err_log_existed);
        // Simulate a refresh that wrote a new plist, created log files, and bootstrapped before failing.
        stage_platform::store::create_private_dir_checked(
            &logs_dir,
            stage_platform::unix::current_uid().unwrap(),
        )
        .unwrap();
        let out_log = logs_dir.join("staged.out.log");
        let err_log = logs_dir.join("staged.err.log");
        stage_platform::store::write_atomic_user_with_mode(&out_log, b"out\n", 0o600).unwrap();
        stage_platform::store::write_atomic_user_with_mode(&err_log, b"err\n", 0o600).unwrap();
        stage_platform::store::write_atomic_user_with_mode(
            &plist,
            b"<plist>new-broken-config</plist>\n",
            0o644,
        )
        .unwrap();
        let errors = rollback_daemon_setup(
            &DaemonRollbackTarget {
                label: "io.stage.staged",
                uid: 501,
                plist: &plist,
                socket: &socket,
                logs_dir: &logs_dir,
            },
            &runner,
            &prior,
            true,
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert!(
            !out_log.exists(),
            "newly created stdout log must be removed on rollback"
        );
        assert!(
            !err_log.exists(),
            "newly created stderr log must be removed on rollback"
        );
        assert_eq!(std::fs::read(&plist).unwrap(), prior_bytes);
        assert!(
            socket.exists(),
            "prior socket must not be destroyed on rollback"
        );
        let calls = runner.calls.lock().unwrap().clone();
        let verbs: Vec<&str> = calls
            .iter()
            .filter_map(|argv| argv.get(1).map(String::as_str))
            .collect();
        assert!(verbs.contains(&"bootout"));
        assert!(verbs.contains(&"bootstrap"));
        assert!(verbs.contains(&"print"));
        let bootstrap = calls
            .iter()
            .find(|argv| argv.get(1).map(String::as_str) == Some("bootstrap"))
            .unwrap();
        assert_eq!(
            bootstrap.last().map(String::as_str),
            Some(plist.to_str().unwrap())
        );
        stage_platform::store::remove_dir_all_if_exists(&root).unwrap();
    }

    struct FailingRunner {
        result: std::result::Result<stage_macos::CommandOutput, StageError>,
    }

    impl ProcessRunner for FailingRunner {
        fn run(
            &self,
            _argv: &[String],
            _timeout_ms: u64,
        ) -> std::result::Result<stage_macos::CommandOutput, StageError> {
            self.result.clone()
        }
    }

    #[test]
    fn capture_prior_daemon_config_refuses_unreadable_plist_and_failed_launchctl() {
        let root = std::env::temp_dir().join(format!(
            "stage-setup-capture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let uid = stage_platform::unix::current_uid().unwrap();
        stage_platform::store::create_private_dir_checked(&root, uid).unwrap();
        let socket = root.join("control.sock");
        let runner = RecordingRunner {
            calls: Mutex::new(Vec::new()),
            loaded: Mutex::new(false),
        };
        // Missing plist/socket + explicit launchctl "not loaded" output is a valid snapshot.
        let plist = root.join("io.stage.staged.plist");
        let logs_dir = root.join("logs");
        let prior = capture_prior_daemon_config(
            "io.stage.staged",
            501,
            &plist,
            &socket,
            &logs_dir,
            &runner,
        )
        .expect("absent prior config is valid when launchctl reports absent");
        assert!(!prior.loaded_before);
        assert!(prior.plist.is_none());
        assert!(!prior.socket_existed);

        // A directory where the plist file belongs is unreadable, never treated as absent.
        stage_platform::store::create_private_dir_checked(&plist, uid).unwrap();
        let error = capture_prior_daemon_config(
            "io.stage.staged",
            501,
            &plist,
            &socket,
            &logs_dir,
            &runner,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::HostIoError);
        stage_platform::store::remove_dir_all_if_exists(&plist).unwrap();

        // Failed launchctl output that is not an absent-service response is an error.
        let failed_runner = FailingRunner {
            result: Ok(stage_macos::CommandOutput::fail(
                1,
                "launchctl: Operation not permitted",
            )),
        };
        let error = capture_prior_daemon_config(
            "io.stage.staged",
            501,
            &plist,
            &socket,
            &logs_dir,
            &failed_runner,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::HostCommandFailed);

        // Runner execution error is also an error, not "not loaded".
        let transport_runner = FailingRunner {
            result: Err(StageError::new(
                ErrorCode::TimeoutOperation,
                stage_core::error::Phase::Preflight,
                "launchctl timed out",
            )),
        };
        let error = capture_prior_daemon_config(
            "io.stage.staged",
            501,
            &plist,
            &socket,
            &logs_dir,
            &transport_runner,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::TimeoutOperation);
        stage_platform::store::remove_dir_all_if_exists(&root).unwrap();
    }
}
