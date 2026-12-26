//! `stage-install`: minimal scoped privileged installer with `install-helper`,
//! `uninstall-helper` and `status` NOPASSWD verbs plus the passworded owner `approve <digest>`
//! gate (not in the sudoers drop-in). Every verb supports `--plan` dry-run.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use stage_core::error::{
    CleanupReport, ErrorCode, ErrorEnvelope, EvidenceRef, PartialState, Phase, RunContext,
    StageError,
};
use stage_engine::platform::SystemClock;
use stage_install::plan::InstallVerb;
use stage_install::{
    bootstrap_placement, check_privileged_invocation, execute_install, execute_status,
    execute_uninstall, layout_path_for_installer, plan_checks, plan_for_verb, InstallConfig,
    InstallPlan, PlanInputs,
};
use stage_macos::signing::MacSignatureVerifier;
use stage_macos::SystemProcessRunner;

#[derive(Parser, Debug)]
#[command(
    name = "stage-install",
    about = "Scoped privileged Stage installer (NOPASSWD: install-helper, uninstall-helper, status; passworded: approve <digest>)"
)]
struct Cli {
    /// Packaging-provided install config (JSON). Omit after bootstrap to read the installed layout.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Render the exact plan/steps without executing
    #[arg(long, alias = "dry-run", global = true)]
    plan: bool,
    /// Machine-readable envelope output
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    verb: Verb,
}

#[derive(Subcommand, Debug)]
enum Verb {
    /// Bootstrap or refresh the root-owned installer, trust anchor, helper, LaunchDaemon and
    /// scoped sudoers drop-in (one sudo command; passwordless afterwards)
    InstallHelper,
    /// Remove the helper, installer, trust anchor, layout, LaunchDaemon and sudoers drop-in
    UninstallHelper,
    /// Verify installer trust, signatures, modes, sudoers drop-in and LaunchDaemon
    Status,
    /// Passworded owner approval: bind a single-use approval to a helper operation digest.
    /// Deliberately NOT in the NOPASSWD sudoers drop-in, so sudo requires the owner's password.
    Approve {
        /// 64-hex operation binding digest from the helper plan/refusal
        digest: String,
    },
}

fn verb_id(verb: &Verb) -> InstallVerb {
    match verb {
        Verb::InstallHelper => InstallVerb::InstallHelper,
        Verb::UninstallHelper => InstallVerb::UninstallHelper,
        Verb::Status => InstallVerb::Status,
        Verb::Approve { .. } => InstallVerb::Status,
    }
}

fn envelope_failure(
    operation: &str,
    errors: Vec<StageError>,
    result: Option<Value>,
) -> ErrorEnvelope {
    ErrorEnvelope::failure_with(
        RunContext::deterministic(operation),
        errors,
        CleanupReport::not_required(),
        PartialState::none(),
        Vec::new(),
        EvidenceRef::default(),
        result,
    )
}

fn envelope_success(operation: &str, result: Value) -> ErrorEnvelope {
    ErrorEnvelope::success(
        RunContext::deterministic(operation),
        result,
        CleanupReport::not_required(),
    )
}

fn render_plan_human(plan: &InstallPlan) {
    println!(
        "stage-install {} plan (owner {} uid {}):",
        plan.verb, plan.owner, plan.owner_uid
    );
    for check in &plan.checks {
        if check.ok {
            println!("check {}: ok", check.id);
        } else {
            println!("check {}: WOULD FAIL: {}", check.id, check.detail);
            if let Some(remediation) = &check.remediation {
                println!("  fix: {remediation}");
            }
        }
    }
    for command in &plan.prerequisite_commands {
        println!("prerequisite: {command}");
    }
    println!("bootstrap: {}", plan.bootstrap_command);
    println!("launchd labels: {}", plan.launchd_labels.join(", "));
    if let Some(sudoers) = &plan.sudoers_drop_in {
        print!(
            "sudoers drop-in {}:\n{}",
            plan.sudoers_path.display(),
            sudoers
        );
    }
    for spec in &plan.files {
        println!(
            "file {} mode {} owner {}:{}",
            spec.path.display(),
            spec.mode,
            spec.owner,
            spec.group
        );
    }
    for path in &plan.removed_files {
        println!("remove {}", path.display());
    }
    for step in &plan.steps {
        println!("step {} [{}] {}", step.id, step.kind, step.description);
        if !step.argv.is_empty() {
            println!(
                "  argv: {}",
                serde_json::to_string(&step.argv).unwrap_or_default()
            );
        }
    }
}

fn render_status_human(report: &stage_install::StatusReport) {
    for check in &report.checks {
        println!(
            "{} {}: {}",
            if check.ok { "ok" } else { "FAIL" },
            check.id,
            check.detail
        );
    }
    println!(
        "installer_trusted={} helper={} label={}",
        report.installer_trusted, report.helper_dest, report.helper_label
    );
}

fn resolve_config(cli: &Cli, current_exe: &Path) -> Result<(InstallConfig, bool), StageError> {
    if let Some(path) = &cli.config {
        let config = InstallConfig::load(path)?;
        return Ok((config, true));
    }
    let layout = layout_path_for_installer(current_exe);
    let config = stage_install::load_pinned_layout(current_exe).map_err(|error| {
        let mut wrapped = StageError::new(
            ErrorCode::ConfigNotInitialized,
            Phase::Parse,
            format!(
                "no trusted installed layout at {}; run the one-time passworded bootstrap \
                 command `sudo <stage-install> --config <install-config.json> install-helper` \
                 first ({})",
                layout.display(),
                error.message
            ),
        );
        wrapped.details = json!({
            "layout": layout.display().to_string(),
            "reason": error.details.get("reason"),
        });
        wrapped
    })?;
    Ok((config, false))
}

fn verify_explicit_config_path(cli: &Cli, config: &InstallConfig) -> Result<(), StageError> {
    let Some(path) = &cli.config else {
        return Ok(());
    };
    let verified = stage_install::check_layout_file(path)?;
    if &verified != config {
        return Err(StageError::new(
            ErrorCode::PolicyHelperIdentityMismatch,
            Phase::Preflight,
            format!(
                "explicit install config {} changed between validation and trust verification",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn run_approve(
    cli: &Cli,
    config: &InstallConfig,
    current_exe: &Path,
    digest: &str,
) -> Result<Value, StageError> {
    config.validate()?;
    if !stage_core::helper::valid_approval_digest(digest) {
        return Err(StageError::new(
            ErrorCode::ConfigUsageInvalid,
            Phase::Parse,
            "approval digest must be 64 hexadecimal characters",
        ));
    }
    let digest = digest.to_ascii_lowercase();
    if cli.plan {
        return Ok(json!({
            "verb": "approve",
            "dry_run": true,
            "digest": digest,
            "state_dir": config.helper_state_dir.display().to_string(),
            "bootstrap_command": stage_core::shellquote::quote_argv(&["sudo", &config.installer_path.display().to_string(), "approve", &digest]),
            "nopasswd_sudoers": false,
            "requires_human_password": true,
            "root_required": true,
            "requires_typed_tty_confirmation": true,
        }));
    }
    let euid = stage_platform::unix::current_uid()?;
    let sudo_uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|value| value.parse::<u32>().ok());
    let sudo_user = std::env::var("SUDO_USER").ok();
    check_privileged_invocation(config, euid, sudo_uid, sudo_user.as_deref())?;
    if current_exe != config.installer_path {
        return Err(StageError::new(
            ErrorCode::PolicyHelperIdentityMismatch,
            Phase::Preflight,
            format!(
                "stage-install approve must be invoked from its root-owned installed path {} (running {})",
                config.installer_path.display(),
                current_exe.display()
            ),
        ));
    }
    verify_explicit_config_path(cli, config)?;
    let approved_by_uid = sudo_uid.unwrap_or(config.owner_uid);
    use stage_engine::platform::Clock as _;
    let now_unix = SystemClock.now_unix();
    let request = stage_install::load_pending_approval_request_in_state_dir(
        &config.helper_state_dir,
        &digest,
        now_unix,
    )?;
    let summary = request.render_summary();
    if cli.json {
        eprintln!("{summary}");
    } else {
        print!("{summary}");
        use std::io::Write as _;
        std::io::stdout().flush().map_err(|error| {
            StageError::new(
                ErrorCode::HostIoError,
                Phase::Preflight,
                format!("write approval summary: {error}"),
            )
        })?;
    }
    stage_install::confirm_approval_on_tty(&request)?;
    stage_install::approve_digest_in_state_dir(
        &config.helper_state_dir,
        &digest,
        approved_by_uid,
        now_unix,
    )
}

fn run(cli: &Cli) -> Result<Value, StageError> {
    let current_exe = std::env::current_exe().map_err(|error| {
        StageError::new(
            ErrorCode::HostIoError,
            Phase::Preflight,
            format!("resolve current executable: {error}"),
        )
    })?;
    let (config, explicit_config) = resolve_config(cli, &current_exe)?;
    if let Verb::Approve { digest } = &cli.verb {
        return run_approve(cli, &config, &current_exe, digest);
    }
    let verb = verb_id(&cli.verb);
    if cli.plan {
        let mut plan = plan_for_verb(&config, &current_exe, verb, true)?;
        let bootstrap = verb == InstallVerb::InstallHelper && current_exe != config.installer_path;
        let explicit_path = if explicit_config {
            cli.config.as_deref()
        } else {
            None
        };
        let temp_root = stage_install::runtime::create_temp_root_for_verify(&config, "plan")?;
        let clock: Arc<dyn stage_engine::platform::Clock> = Arc::new(SystemClock);
        let runner = Arc::new(SystemProcessRunner::new(clock));
        let verifier = MacSignatureVerifier::new(runner, temp_root.clone());
        plan.checks = plan_checks(&PlanInputs {
            config: &config,
            verb,
            installer_source: &current_exe,
            explicit_config: explicit_path,
            bootstrap,
            verifier: &verifier,
        });
        stage_install::remove_staging_dir(&temp_root)?;
        if verb == InstallVerb::InstallHelper {
            if let Some(path) = explicit_path {
                let acceptable = plan
                    .checks
                    .iter()
                    .any(|check| check.id == "config-file" && check.ok);
                let placement = bootstrap_placement(path, acceptable, &|dir| dir.symlink_metadata().is_ok());
                plan.bootstrap_command = stage_core::shellquote::quote_argv(&[
                    "sudo",
                    &current_exe.display().to_string(),
                    "--config",
                    &placement.config_path.display().to_string(),
                    verb.as_str(),
                ]);
                plan.prerequisite_commands = placement.prerequisite_commands;
            } else {
                plan.bootstrap_command = stage_core::shellquote::quote_argv(&[
                    "sudo",
                    &config.installer_path.display().to_string(),
                    verb.as_str(),
                ]);
            }
        }
        return serde_json::to_value(plan).map_err(|error| {
            StageError::new(
                ErrorCode::HarnessInternalError,
                Phase::Report,
                format!("serialize install plan: {error}"),
            )
        });
    }
    let euid = stage_platform::unix::current_uid()?;
    let sudo_uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|value| value.parse::<u32>().ok());
    let sudo_user = std::env::var("SUDO_USER").ok();
    check_privileged_invocation(&config, euid, sudo_uid, sudo_user.as_deref())?;
    verify_explicit_config_path(cli, &config)?;
    let bootstrap = verb == InstallVerb::InstallHelper && current_exe != config.installer_path;
    if !bootstrap && current_exe != config.installer_path {
        let mut error = StageError::new(
            ErrorCode::PolicyHelperIdentityMismatch,
            Phase::Preflight,
            format!(
                "stage-install must be invoked from its root-owned installed path {} (running {})",
                config.installer_path.display(),
                current_exe.display()
            ),
        );
        error.details = json!({
            "reason": "installer_path_mismatch",
            "installed_path": config.installer_path.display().to_string(),
            "running_path": current_exe.display().to_string(),
        });
        return Err(error);
    }
    let clock: Arc<dyn stage_engine::platform::Clock> = Arc::new(SystemClock);
    let runner = Arc::new(SystemProcessRunner::new(clock));
    let temp_root = stage_install::create_private_staging_dir(&config, "verify")?;
    let verifier = MacSignatureVerifier::new(runner.clone(), temp_root.clone());
    let result = (|| -> Result<Value, StageError> {
        match verb {
            InstallVerb::InstallHelper => {
                plan_preflight_plan(&config, &current_exe, verb)?;
                execute_install(&config, &current_exe, bootstrap, &verifier, runner.as_ref())
            }
            InstallVerb::UninstallHelper => {
                plan_preflight_plan(&config, &current_exe, verb)?;
                execute_uninstall(&config, &verifier, runner.as_ref())
            }
            InstallVerb::Status => {
                let report = execute_status(&config, &current_exe, &verifier, runner.as_ref());
                if report.healthy() {
                    serde_json::to_value(&report).map_err(|error| {
                        StageError::new(
                            ErrorCode::HarnessInternalError,
                            Phase::Report,
                            format!("serialize installer status: {error}"),
                        )
                    })
                } else {
                    let mut error = report.first_error().unwrap_or_else(|| {
                        StageError::new(
                            ErrorCode::PolicyHelperIdentityMismatch,
                            Phase::Preflight,
                            "installer status is unhealthy",
                        )
                    });
                    error.details["report"] = serde_json::to_value(&report).map_err(|error| {
                        StageError::new(
                            ErrorCode::HarnessInternalError,
                            Phase::Report,
                            format!("serialize installer status: {error}"),
                        )
                    })?;
                    Err(error)
                }
            }
        }
    })();
    let cleanup = stage_install::remove_staging_dir(&temp_root);
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(cleanup_error)) => Err(cleanup_error),
        (Err(error), Err(cleanup_error)) => {
            let mut combined = error;
            combined.details["temp_cleanup_error"] = serde_json::json!(cleanup_error.message);
            Err(combined)
        }
    }
}

fn plan_preflight_plan(
    config: &InstallConfig,
    current_exe: &Path,
    verb: InstallVerb,
) -> Result<(), StageError> {
    let plan = plan_for_verb(config, current_exe, verb, false)?;
    for step in &plan.steps {
        if step.kind == "command" {
            stage_install::plan::validate_step_argv(&step.argv)?;
        }
        if step.requires_root && stage_platform::unix::current_uid()? != 0 {
            return Err(StageError::new(
                ErrorCode::PolicyApprovalRequired,
                Phase::Preflight,
                "installer step requires root",
            ));
        }
    }
    Ok(())
}

fn emit(json_mode: bool, envelope: &ErrorEnvelope, human: impl FnOnce(&Value)) -> i32 {
    let value = envelope.to_json();
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
    } else if envelope.ok {
        if let Some(result) = value.get("result") {
            human(result);
        }
    } else if let Some(error) = envelope.errors.first() {
        eprintln!("stage-install: [{}] {}", error.code, error.message);
        if !error.remediation.summary.is_empty() {
            eprintln!("  {}", error.remediation.summary);
        }
    }
    i32::from(envelope.exit_code())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let json_mode = args.iter().any(|arg| arg == "--json");
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(error) => {
            use clap::error::ErrorKind;
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                if let Err(print_error) = error.print() {
                    eprintln!("stage-install: failed to print help: {print_error}");
                }
                return ExitCode::from(if error.use_stderr() { 2 } else { 0 });
            }
            let stage_error = StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Parse,
                error.to_string(),
            );
            let envelope = envelope_failure("stage.install", vec![stage_error], None);
            let code = emit(json_mode, &envelope, |_| {});
            return ExitCode::from(u8::try_from(code).unwrap_or(5));
        }
    };
    match run(&cli) {
        Ok(result) => {
            let is_plan = cli.plan;
            let is_status = matches!(cli.verb, Verb::Status);
            let envelope = envelope_success("stage.install", result);
            let code = emit(cli.json, &envelope, |value| {
                if is_plan {
                    if let Ok(plan) = serde_json::from_value::<InstallPlan>(value.clone()) {
                        render_plan_human(&plan);
                    } else {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(value).unwrap_or_default()
                        );
                    }
                } else if is_status {
                    if let Ok(report) =
                        serde_json::from_value::<stage_install::StatusReport>(value.clone())
                    {
                        render_status_human(&report);
                    } else {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(value).unwrap_or_default()
                        );
                    }
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(value).unwrap_or_default()
                    );
                }
            });
            ExitCode::from(u8::try_from(code).unwrap_or(u8::MIN))
        }
        Err(error) => {
            let envelope = envelope_failure("stage.install", vec![error], None);
            let code = emit(cli.json, &envelope, |_| {});
            ExitCode::from(u8::try_from(code).unwrap_or(5))
        }
    }
}
