//! Narrow allowlisted Stage privileged helper CLI. `--serve` exposes the root Unix-socket
//! channel; one-shot invocations are read-only dry-run plans (mutating operations execute only
//! through the channel after bound single-use approval). Shell-free argv only.

#![forbid(unsafe_code)]

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;

use stage_core::helper::{
    parse_helper_op_args, preview_helper_op_with_context, validate_helper_op_args, HelperOp,
    DEFAULT_HELPER_STATE_DIR,
};
use stage_helper::{
    ensure_shell_free_pub as ensure_shell_free, failure, print_dry_run_plan,
    read_baseline_snapshot, serve_channel, HelperConfig, HelperFailure, HelperHost, SystemHost,
};

#[derive(Parser, Debug)]
#[command(
    name = "stage-helper",
    about = "Narrow allowlisted Stage privileged helper (R1/R21 guarded; shell-free argv)"
)]
struct Cli {
    /// Run the privileged Unix-socket helper channel (root LaunchDaemon)
    #[arg(long, global = true)]
    serve: bool,
    /// Root-owned channel socket path (required with --serve)
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Configured console owner uid allowed to talk to the helper channel
    #[arg(long, global = true)]
    owner_uid: Option<u32>,
    /// Configured stage account name bound to every account-targeting operation
    #[arg(long, global = true)]
    stage_account: Option<String>,
    /// Configured stage account uid bound to every account-targeting operation
    #[arg(long, global = true)]
    stage_uid: Option<u32>,
    /// Root-private helper state directory for approvals and baseline snapshots
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    /// Plan and print the exact macOS commands without executing
    #[arg(long, alias = "plan", global = true)]
    dry_run: bool,
    /// Execute the commands (macOS only; one-shot execution is disabled — use the channel)
    #[arg(long, global = true)]
    execute: bool,
    /// Structured JSON output
    #[arg(long, global = true)]
    json: bool,
    /// Operation verb and flags, parsed by the shared typed helper parser
    #[arg(trailing_var_arg = true)]
    operation: Vec<String>,
}

fn refusal(message: impl Into<String>) -> anyhow::Error {
    stage_core::Error::Refused(vec![message.into()]).into()
}

fn run_one_shot(cli: Cli) -> Result<i32> {
    if cli.operation.is_empty() {
        return Err(refusal("missing helper operation verb"));
    }
    let is_macos = cfg!(target_os = "macos");
    if cli.execute && !is_macos {
        return Err(refusal(
            "refusing --execute on non-macOS: stage-helper only executes on macOS",
        ));
    }
    if cli.execute {
        return Err(refusal(
            "one-shot --execute is disabled; operations execute only through the root helper channel",
        ));
    }
    let op = parse_helper_op_args(&cli.operation).map_err(refusal)?;
    // Argument validation needs no host observation: do it before the console probe so a bad
    // argument is refused identically on every platform, whatever the host session looks like.
    validate_helper_op_args(&op).map_err(anyhow::Error::new)?;
    let default_state_dir = std::path::PathBuf::from(DEFAULT_HELPER_STATE_DIR);
    let state_dir = cli.state_dir.as_ref().unwrap_or(&default_state_dir);
    let baseline = match &op {
        HelperOp::RestoreBaseline { uid, .. } => {
            let state_dir = cli.state_dir.as_ref().ok_or_else(|| {
                refusal(
                    "--state-dir is required to plan restore-baseline from the persisted snapshot",
                )
            })?;
            Some(read_baseline_snapshot(state_dir, *uid)?)
        }
        _ => None,
    };
    let host = SystemHost::new();
    let console = host.console()?;
    let observed_disabled = match &op {
        HelperOp::RestoreBaseline { uid, .. } => {
            if !is_macos {
                return Err(refusal(format!(
                    "current disabled-label observation unavailable on non-macOS for restore-baseline (uid {uid}); launchctl print-disabled requires macOS"
                )));
            }
            let argv = vec![
                String::from("/bin/launchctl"),
                String::from("print-disabled"),
                format!("gui/{uid}"),
            ];
            let output = host.run(&argv, 5_000)?;
            if !output.success {
                return Err(refusal(format!(
                    "current disabled-label observation unavailable for uid {uid}: launchctl print-disabled failed"
                )));
            }
            Some(
                stage_core::helper::parse_launchctl_disabled(&output.stdout)
                    .map_err(anyhow::Error::new)?,
            )
        }
        _ => None,
    };
    let plan = preview_helper_op_with_context(
        op,
        host.now_unix(),
        Some(&console),
        baseline.as_ref(),
        state_dir,
        observed_disabled.as_deref(),
    )
    .map_err(anyhow::Error::new)?;
    let commands = &plan.details.commands;
    ensure_shell_free(commands)?;
    print_dry_run_plan(cli.json, &plan, commands)?;
    Ok(0)
}

fn run_serve(cli: Cli) -> Result<i32> {
    if cfg!(target_os = "macos") {
        let euid = stage_platform::unix::current_uid().map_err(|error| {
            anyhow::anyhow!("current uid observation failed: {}", error.message)
        })?;
        if euid != 0 {
            return Err(failure(
                stage_core::error::ErrorCode::PolicyHelperOpUnapproved,
                "helper channel must run as root on macOS",
            ));
        }
    }
    let socket = cli.socket.clone().ok_or_else(|| {
        failure(
            stage_core::error::ErrorCode::ConfigUsageInvalid,
            "--serve requires --socket <path>",
        )
    })?;
    let owner_uid = cli.owner_uid.ok_or_else(|| {
        failure(
            stage_core::error::ErrorCode::ConfigUsageInvalid,
            "--serve requires --owner-uid <uid>",
        )
    })?;
    let stage_account = cli.stage_account.clone().ok_or_else(|| {
        failure(
            stage_core::error::ErrorCode::ConfigUsageInvalid,
            "--serve requires --stage-account <name>",
        )
    })?;
    let stage_uid = cli.stage_uid.ok_or_else(|| {
        failure(
            stage_core::error::ErrorCode::ConfigUsageInvalid,
            "--serve requires --stage-uid <uid>",
        )
    })?;
    let state_dir = cli.state_dir.clone().ok_or_else(|| {
        failure(
            stage_core::error::ErrorCode::ConfigUsageInvalid,
            "--serve requires --state-dir <path>",
        )
    })?;
    let config = HelperConfig {
        owner_uid,
        stage_account,
        stage_uid,
        state_dir,
        socket,
    };
    let host = SystemHost::new();
    serve_channel(&config, &host)?;
    Ok(0)
}

fn run(cli: Cli) -> Result<i32> {
    if cli.serve {
        return run_serve(cli);
    }
    run_one_shot(cli)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_mode = cli.json;
    match run(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err(error) => {
            let code = if let Some(host_error) = error.downcast_ref::<HelperFailure>() {
                host_error.code.exit()
            } else if let Some(stage_core::Error::Refused(_)) =
                error.downcast_ref::<stage_core::Error>()
            {
                97
            } else if let Some(stage_core::Error::Stage(stage_error)) =
                error.downcast_ref::<stage_core::Error>()
            {
                stage_error.code.exit()
            } else if let Some(stage_core::Error::Timeout(_)) =
                error.downcast_ref::<stage_core::Error>()
            {
                98
            } else {
                1
            };
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": false,
                        "error": format!("{error:#}"),
                        "error_code": if code == 97 { "refused" } else { "error" },
                    })
                );
            } else {
                eprintln!("stage-helper: {error:#}");
            }
            ExitCode::from(code)
        }
    }
}
