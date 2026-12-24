//! Narrow allowlisted Stage privileged helper. Every operation is validated through
//! `stage_core::helper::plan_helper_op` and, when required, through the R21 approvals queue
//! (`verify_executable`). Commands are exact shell-free argv vectors; dry-run prints them,
//! execution is macOS-only and fails closed with exit 97 elsewhere.

#![forbid(unsafe_code)]

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use std::time::{SystemTime, UNIX_EPOCH};

use stage_core::approvals::{verify_executable, ApprovalRequest};
use stage_core::helper::{plan_helper_op_with_console, ConsoleIdentity, HelperOp, HelperPlan};

#[derive(Parser, Debug)]
#[command(
    name = "stage-helper",
    about = "Narrow allowlisted Stage privileged helper (R1/R21 guarded; shell-free argv)"
)]
struct Cli {
    /// Approvals queue JSON file (required for operations that need R21 approval)
    #[arg(long, global = true)]
    approvals_file: Option<PathBuf>,
    /// Approved request id from the approvals queue
    #[arg(long, global = true)]
    approval_id: Option<String>,
    /// Plan and print the exact macOS commands without executing (default on non-macOS)
    #[arg(long, alias = "plan", global = true, conflicts_with = "execute")]
    dry_run: bool,
    /// Execute the commands (macOS only; fails closed with exit 97 elsewhere)
    #[arg(long, global = true, conflicts_with = "dry_run")]
    execute: bool,
    /// Structured JSON output
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: HelperCommand,
}

#[derive(Subcommand, Debug)]
enum HelperCommand {
    /// Create a hidden non-admin (or admin) stage account
    CreateAccount {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
        #[arg(long, default_value = "")]
        full_name: String,
        #[arg(long)]
        admin: bool,
    },
    /// Remove a stage account and its home
    RemoveAccount {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
    },
    /// Seed a golden home and pre-login disable labels
    SeedGoldenHome {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        profile_hash: String,
        #[arg(long = "disable-label", alias = "prelogin-disable-label")]
        disable_labels: Vec<String>,
    },
    /// Verify a provisioned stage account is present, non-admin and matches the uid
    VerifyAccount {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
    },
    /// Verify a stage golden-home snapshot exists
    VerifyGoldenHome {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
        #[arg(long = "golden-tag", alias = "golden-home-tag")]
        golden_tag: String,
    },
    /// Snapshot the stage account baseline label state
    SnapshotBaseline {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
    },
    /// Restore the stage account baseline label state
    RestoreBaseline {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
    },
    /// Verify the stage account baseline label state
    VerifyBaseline {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
    },
    /// Log out only the stage account GUI session (never the console user)
    LogoutStageSession {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
    },
    /// Reset a stage home from its golden snapshot
    ResetHome {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
        #[arg(long = "golden-tag", alias = "golden-home-tag")]
        golden_tag: String,
    },
    /// Apply per-stage pf firewall rules
    ApplyFirewall {
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        allow_localhost_only: bool,
    },
    /// Seed one allowlisted TCC approval into a stage user's TCC database
    SeedTcc {
        #[arg(long)]
        account: String,
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        service: String,
        #[arg(long)]
        bundle_id: String,
    },
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn refusal(message: impl Into<String>) -> anyhow::Error {
    stage_core::Error::Refused(vec![message.into()]).into()
}

fn to_helper_op(command: &HelperCommand) -> HelperOp {
    match command {
        HelperCommand::CreateAccount {
            account,
            uid,
            full_name,
            admin,
        } => HelperOp::CreateStageAccount {
            account: account.clone(),
            uid: *uid,
            full_name: full_name.clone(),
            admin: *admin,
        },
        HelperCommand::RemoveAccount { account, uid } => HelperOp::RemoveStageAccount {
            account: account.clone(),
            uid: *uid,
        },
        HelperCommand::SeedGoldenHome {
            account,
            uid,
            profile_hash,
            disable_labels,
        } => HelperOp::SeedGoldenHome {
            account: account.clone(),
            uid: *uid,
            profile_hash: profile_hash.clone(),
            prelogin_disable_labels: disable_labels.clone(),
        },
        HelperCommand::ResetHome {
            account,
            uid,
            golden_tag,
        } => HelperOp::ResetHomeFromGolden {
            account: account.clone(),
            uid: *uid,
            golden_home_tag: golden_tag.clone(),
        },
        HelperCommand::VerifyAccount { account, uid } => HelperOp::VerifyStageAccount {
            account: account.clone(),
            uid: *uid,
        },
        HelperCommand::VerifyGoldenHome {
            account,
            uid,
            golden_tag,
        } => HelperOp::VerifyGoldenHome {
            account: account.clone(),
            uid: *uid,
            golden_home_tag: golden_tag.clone(),
        },
        HelperCommand::SnapshotBaseline { account, uid } => HelperOp::SnapshotBaseline {
            account: account.clone(),
            uid: *uid,
        },
        HelperCommand::RestoreBaseline { account, uid } => HelperOp::RestoreBaseline {
            account: account.clone(),
            uid: *uid,
        },
        HelperCommand::VerifyBaseline { account, uid } => HelperOp::VerifyBaseline {
            account: account.clone(),
            uid: *uid,
        },
        HelperCommand::LogoutStageSession { account, uid } => HelperOp::LogoutStageSession {
            account: account.clone(),
            uid: *uid,
        },
        HelperCommand::ApplyFirewall {
            uid,
            allow_localhost_only,
        } => HelperOp::ApplyFirewallRules {
            uid: *uid,
            allow_localhost_only: *allow_localhost_only,
        },
        HelperCommand::SeedTcc {
            account,
            uid,
            service,
            bundle_id,
        } => HelperOp::SeedTccApproval {
            account: account.clone(),
            uid: *uid,
            service: service.clone(),
            bundle_id: bundle_id.clone(),
        },
    }
}

fn requires_approval(op: &HelperOp) -> bool {
    matches!(
        op,
        HelperOp::RemoveStageAccount { .. } | HelperOp::SeedTccApproval { .. }
    ) || matches!(op, HelperOp::CreateStageAccount { admin: true, .. })
}

fn load_approval(cli: &Cli, op: &HelperOp, now_unix: u64) -> Result<Option<ApprovalRequest>> {
    if !requires_approval(op) {
        return Ok(None);
    }
    let Some(id) = cli.approval_id.as_deref() else {
        return Err(refusal(
            "this helper operation requires --approval-id from the R21 approvals queue",
        ));
    };
    let Some(file) = cli.approvals_file.as_deref() else {
        return Err(refusal(
            "this helper operation requires --approvals-file for R21 approval verification",
        ));
    };
    let request = verify_executable(file, id, now_unix)?;
    Ok(Some(request))
}

fn os_argv(parts: Vec<String>) -> Vec<String> {
    parts
}

/// Exact shell-free macOS system commands for the validated operation. Arguments with spaces
/// stay single argv elements; no command ever invokes a shell.
fn underlying_commands(op: &HelperOp) -> Vec<Vec<String>> {
    let mut commands: Vec<Vec<String>> = Vec::new();
    match op {
        HelperOp::CreateStageAccount {
            account,
            uid,
            full_name,
            admin,
        } => {
            let home = format!("/Users/{account}");
            let uid_text = uid.to_string();
            commands.push(os_argv(vec![
                String::from("/usr/sbin/sysadminctl"),
                String::from("-addUser"),
                account.clone(),
                String::from("-fullName"),
                full_name.clone(),
                String::from("-UID"),
                uid_text,
                String::from("-home"),
                home.clone(),
                String::from("-shell"),
                String::from("/bin/zsh"),
                String::from("-password"),
                String::from("-"),
            ]));
            commands.push(os_argv(vec![
                String::from("/usr/bin/dscl"),
                String::from("."),
                String::from("-create"),
                home,
                String::from("IsHidden"),
                String::from("1"),
            ]));
            if *admin {
                commands.push(os_argv(vec![
                    String::from("/usr/sbin/dseditgroup"),
                    String::from("-o"),
                    String::from("edit"),
                    String::from("-a"),
                    account.clone(),
                    String::from("-t"),
                    String::from("user"),
                    String::from("admin"),
                ]));
            }
        }
        HelperOp::RemoveStageAccount { account, .. } => {
            commands.push(os_argv(vec![
                String::from("/usr/sbin/sysadminctl"),
                String::from("-deleteUser"),
                account.clone(),
                String::from("-secure"),
            ]));
            commands.push(os_argv(vec![
                String::from("/usr/bin/dscl"),
                String::from("."),
                String::from("-delete"),
                format!("/Users/{account}"),
            ]));
        }
        HelperOp::SeedGoldenHome {
            account,
            uid,
            profile_hash,
            prelogin_disable_labels,
        } => {
            let home = format!("/Users/{account}");
            commands.push(os_argv(vec![
                String::from("/usr/bin/install"),
                String::from("-d"),
                String::from("-m"),
                String::from("0750"),
                String::from("-o"),
                account.clone(),
                home.clone(),
            ]));
            commands.push(os_argv(vec![
                String::from("/usr/bin/xattr"),
                String::from("-w"),
                String::from("org.stage.profile"),
                profile_hash.clone(),
                home,
            ]));
            for label in prelogin_disable_labels {
                commands.push(os_argv(vec![
                    String::from("/bin/launchctl"),
                    String::from("disable"),
                    format!("gui/{uid}/{label}"),
                ]));
            }
        }
        HelperOp::ResetHomeFromGolden {
            account,
            golden_home_tag,
            ..
        } => {
            let home = format!("/Users/{account}");
            commands.push(os_argv(vec![
                String::from("/usr/bin/ditto"),
                format!("/Library/Application Support/Stage/golden/{golden_home_tag}"),
                home.clone(),
            ]));
            commands.push(os_argv(vec![
                String::from("/usr/sbin/chown"),
                String::from("-R"),
                format!("{account}:staff"),
                home,
            ]));
        }
        HelperOp::VerifyStageAccount { account, uid } => {
            commands.push(os_argv(vec![
                String::from("/usr/bin/id"),
                String::from("-u"),
                account.clone(),
            ]));
            commands.push(os_argv(vec![
                String::from("/usr/bin/dscl"),
                String::from("."),
                String::from("-read"),
                format!("/Users/{account}"),
                String::from("UniqueID"),
            ]));
            commands.push(os_argv(vec![
                String::from("/usr/bin/dscl"),
                String::from("."),
                String::from("-read"),
                String::from("/Groups/admin"),
                String::from("GroupMembership"),
            ]));
            if *uid < 502 {
                commands.clear();
            }
        }
        HelperOp::VerifyGoldenHome {
            account,
            golden_home_tag,
            ..
        } => {
            commands.push(os_argv(vec![
                String::from("/bin/ls"),
                String::from("-ld"),
                format!("/Library/Application Support/Stage/golden/{golden_home_tag}"),
            ]));
            commands.push(os_argv(vec![
                String::from("/bin/ls"),
                String::from("-ld"),
                format!("/Users/{account}"),
            ]));
        }
        HelperOp::SnapshotBaseline { uid, .. }
        | HelperOp::RestoreBaseline { uid, .. }
        | HelperOp::VerifyBaseline { uid, .. } => {
            commands.push(os_argv(vec![
                String::from("/bin/launchctl"),
                String::from("print-disabled"),
                format!("gui/{uid}"),
            ]));
        }
        HelperOp::LogoutStageSession { uid, .. } => {
            commands.push(os_argv(vec![
                String::from("/bin/launchctl"),
                String::from("bootout"),
                format!("gui/{uid}"),
            ]));
            commands.push(os_argv(vec![
                String::from("/bin/ps"),
                String::from("-axo"),
                String::from("uid=,comm="),
            ]));
        }
        HelperOp::ApplyFirewallRules {
            uid,
            allow_localhost_only,
        } => {
            let suffix = if *allow_localhost_only {
                "localhost"
            } else {
                "open"
            };
            commands.push(os_argv(vec![
                String::from("/sbin/pfctl"),
                String::from("-a"),
                format!("org.stage/{uid}"),
                String::from("-f"),
                format!("/etc/stage/pf/{uid}-{suffix}.conf"),
            ]));
            commands.push(os_argv(vec![
                String::from("/sbin/pfctl"),
                String::from("-E"),
            ]));
        }
        HelperOp::SeedTccApproval {
            account,
            service,
            bundle_id,
            ..
        } => {
            let tcc_db =
                format!("/Users/{account}/Library/Application Support/com.apple.TCC/TCC.db");
            let sql = format!(
                "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version) VALUES ('{}', '{}', 0, 2, 2, 1)",
                service.replace('\'', "''"),
                bundle_id.replace('\'', "''")
            );
            commands.push(os_argv(vec![String::from("/usr/bin/sqlite3"), tcc_db, sql]));
        }
    }
    commands
}

fn ensure_shell_free(commands: &[Vec<String>]) -> Result<()> {
    for argv in commands {
        let Some(program) = argv.first() else {
            return Err(refusal("empty command argv"));
        };
        if !program.starts_with('/') {
            return Err(refusal(format!(
                "command program must be an absolute path, got '{program}'"
            )));
        }
        for arg in argv {
            if matches!(arg.as_str(), "sh" | "bash" | "zsh" | "dash" | "-c") {
                return Err(refusal(format!(
                    "shell invocation is forbidden in helper argv: {argv:?}"
                )));
            }
            if arg.contains('\n') || arg.contains('\r') {
                return Err(refusal("newlines are forbidden in helper argv"));
            }
        }
    }
    Ok(())
}

fn execute_commands(commands: &[Vec<String>]) -> Result<Vec<String>> {
    ensure_shell_free(commands)?;
    let mut outputs = Vec::new();
    for argv in commands {
        let program = argv.first().ok_or_else(|| anyhow!("empty command argv"))?;
        let output = ProcessCommand::new(program)
            .args(&argv[1..])
            .output()
            .map_err(|error| anyhow!("run {}: {error}", argv.join(" ")))?;
        if !output.status.success() {
            return Err(anyhow!(
                "command failed ({}): {}",
                output.status,
                argv.join(" ")
            ));
        }
        outputs.push(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    Ok(outputs)
}

pub fn validate_execution(op: &HelperOp, outputs: &[String]) -> Result<()> {
    match op {
        HelperOp::VerifyStageAccount { account, uid } => {
            let reported_uid = outputs
                .first()
                .map(|value| value.trim().to_owned())
                .unwrap_or_default();
            if reported_uid != uid.to_string() {
                return Err(anyhow!(
                    "stage account {account} uid mismatch: expected {uid}, found '{reported_uid}'"
                ));
            }
            let unique_id_observed = outputs
                .get(1)
                .map(|value| {
                    value
                        .lines()
                        .any(|line| line.trim() == format!("UniqueID: {uid}"))
                })
                .unwrap_or(false);
            if !unique_id_observed {
                return Err(anyhow!(
                    "stage account {account} directory-service UniqueID does not match {uid}"
                ));
            }
            if outputs
                .get(2)
                .map(|membership| {
                    membership
                        .split(|ch: char| ch.is_whitespace() || ch == ',')
                        .any(|member| member == account)
                })
                .unwrap_or(false)
            {
                return Err(anyhow!(
                    "stage account {account} must not be a member of the admin group"
                ));
            }
        }
        HelperOp::VerifyGoldenHome {
            golden_home_tag, ..
        } => {
            if outputs.is_empty() {
                return Err(anyhow!(
                    "golden-home verification returned no observed paths for {golden_home_tag}"
                ));
            }
        }
        HelperOp::LogoutStageSession { uid, .. } => {
            let processes = outputs.last().map(String::as_str).unwrap_or("");
            for line in processes.lines() {
                let mut parts = line.split_whitespace();
                let line_uid = parts.next().and_then(|value| value.parse::<u32>().ok());
                let comm = parts.collect::<Vec<_>>().join(" ");
                if line_uid == Some(*uid) && comm.trim_end().ends_with("/loginwindow") {
                    return Err(anyhow!(
                        "stage session for uid {uid} is still present after logout"
                    ));
                }
            }
        }
        HelperOp::SnapshotBaseline { .. }
        | HelperOp::RestoreBaseline { .. }
        | HelperOp::VerifyBaseline { .. } => {
            let printed = outputs.join("\n");
            for line in printed.lines() {
                let trimmed = line.trim();
                for label in stage_core::helper::protected_labels() {
                    let quoted = format!("\"{label}\"");
                    if trimmed.contains(&quoted)
                        && (trimmed.contains("=> true") || trimmed.contains("=> disabled"))
                    {
                        return Err(anyhow!(
                            "protected label {label} is disabled; baseline restore required"
                        ));
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn print_output(
    json_mode: bool,
    plan: &HelperPlan,
    commands: &[Vec<String>],
    dry_run: bool,
) -> Result<()> {
    let value = json!({
        "ok": true,
        "dry_run": dry_run,
        "platform": if cfg!(target_os = "macos") { "macos" } else { "non_macos" },
        "op": &plan.op,
        "summary": plan.summary,
        "approval_id": plan.approval_id,
        "requires_approval": plan.requires_approval,
        "users": plan.details.users,
        "files": plan.details.files,
        "launchd_labels": plan.details.launchd_labels,
        "privileges": plan.details.privileges,
        "details": &plan.details,
        "helper_argv": plan.argv,
        "commands": commands,
    });
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!(
            "{}: {}",
            if dry_run { "dry-run" } else { "executed" },
            plan.summary
        );
        println!(
            "approval_id: {} requires_approval: {}",
            plan.approval_id.as_deref().unwrap_or("-"),
            plan.requires_approval
        );
        if !plan.details.users.is_empty() {
            println!("users: {}", plan.details.users.join(", "));
        }
        if !plan.details.files.is_empty() {
            println!("files: {}", plan.details.files.join(", "));
        }
        if !plan.details.launchd_labels.is_empty() {
            println!("launchd_labels: {}", plan.details.launchd_labels.join(", "));
        }
        if !plan.details.privileges.is_empty() {
            println!("privileges: {}", plan.details.privileges.join(", "));
        }
        for argv in commands {
            println!("argv: {}", serde_json::to_string(argv)?);
        }
    }
    Ok(())
}

fn mutating_op(op: &HelperOp) -> bool {
    matches!(
        op,
        HelperOp::CreateStageAccount { .. }
            | HelperOp::RemoveStageAccount { .. }
            | HelperOp::SeedGoldenHome { .. }
            | HelperOp::ResetHomeFromGolden { .. }
            | HelperOp::ApplyFirewallRules { .. }
            | HelperOp::SeedTccApproval { .. }
            | HelperOp::LogoutStageSession { .. }
    )
}

fn console_probe() -> Result<ConsoleIdentity> {
    let clock: std::sync::Arc<dyn stage_engine::platform::Clock> =
        std::sync::Arc::new(stage_engine::platform::SystemClock);
    let runner = stage_macos::SystemProcessRunner::new(clock);
    stage_macos::console::probe_console_identity(&runner)
        .map_err(|error| refusal(format!("{}: {}", error.code, error.message)))
}

fn current_euid() -> u32 {
    ProcessCommand::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8_lossy(&output.stdout).trim().parse().ok())
        .unwrap_or(1)
}

fn run(cli: Cli) -> Result<i32> {
    let is_macos = cfg!(target_os = "macos");
    let dry_run = if cli.dry_run {
        true
    } else if cli.execute {
        false
    } else {
        !is_macos
    };
    if !dry_run && !is_macos {
        return Err(refusal(
            "refusing --execute on non-macOS: stage-helper only executes on macOS",
        ));
    }

    let op = to_helper_op(&cli.command);
    let now = now_unix();
    let approval = load_approval(&cli, &op, now)?;
    let console = console_probe()?;
    let plan = plan_helper_op_with_console(op, approval.as_ref(), now, Some(&console))?;
    let commands = underlying_commands(&plan.op);
    ensure_shell_free(&commands)?;

    if dry_run {
        print_output(cli.json, &plan, &commands, true)?;
        return Ok(0);
    }
    if mutating_op(&plan.op) && current_euid() != 0 {
        return Err(refusal(
            "mutating helper operations must run as root (local approvals/owner only)",
        ));
    }
    let outputs = execute_commands(&commands)?;
    validate_execution(&plan.op, &outputs)?;
    let console_after = console_probe()?;
    if console_after != console {
        return Err(refusal(
            "console user identity changed during helper execution",
        ));
    }
    print_output(cli.json, &plan, &commands, false)?;
    Ok(0)
}

fn main() {
    let cli = Cli::parse();
    let json_mode = cli.json;
    let code = match run(cli) {
        Ok(code) => code,
        Err(error) => {
            let code = match error.downcast_ref::<stage_core::Error>() {
                Some(stage_core::Error::Refused(_)) => 97,
                Some(stage_core::Error::Timeout(_)) => 98,
                None => 1,
                Some(_) => 1,
            };
            if json_mode {
                let error_code = if code == 97 { "refused" } else { "error" };
                println!(
                    "{}",
                    json!({
                        "ok": false,
                        "error": format!("{error:#}"),
                        "error_code": error_code,
                    })
                );
            } else {
                eprintln!("stage-helper: {error:#}");
            }
            code
        }
    };
    std::process::exit(code);
}
