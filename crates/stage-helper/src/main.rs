//! Narrow allowlisted Stage privileged helper. Every operation is validated through
//! `stage_core::helper::plan_helper_op` and, when required, through the R21 approvals queue
//! (`verify_executable`). Commands are exact shell-free argv vectors; dry-run prints them,
//! execution is macOS-only and fails closed with exit 97 elsewhere.

#![forbid(unsafe_code)]

use anyhow::{anyhow, Result};
use clap::Parser;
use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use stage_core::error::ErrorCode;
use stage_core::helper::{
    approval_confirmation_phrase, ensure_protected_labels_enabled, helper_is_mutating,
    helper_op_binding_digest, helper_op_kind, helper_policy_digest, helper_requires_approval,
    parse_helper_op_args, parse_launchctl_disabled, preview_helper_op, ConsoleIdentity,
    HelperApprovalRecord, HelperApprovalStore, HelperBaselineRecord, HelperChannelAction,
    HelperChannelRequest, HelperChannelResponse, HelperOp, HelperPlan, HelperReceipt,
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
    /// Root channel socket path (required with --serve)
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    /// Configured owner uid allowed to talk to the helper channel (required with --serve)
    #[arg(long, global = true)]
    owner_uid: Option<u32>,
    /// Root-private helper state directory for approvals and baseline snapshots
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    /// Plan and print the exact macOS commands without executing (default on non-macOS)
    #[arg(long, alias = "plan", global = true, conflicts_with = "execute")]
    dry_run: bool,
    /// Execute the commands (macOS only; fails closed with exit 97 elsewhere)
    #[arg(long, global = true, conflicts_with = "dry_run")]
    execute: bool,
    /// Structured JSON output
    #[arg(long, global = true)]
    json: bool,
    /// Operation verb and flags, parsed by the shared typed helper parser
    #[arg(trailing_var_arg = true)]
    operation: Vec<String>,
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
        HelperOp::VerifyStageAccountAbsent { account, .. } => {
            commands.push(os_argv(vec![
                String::from("/usr/bin/dscl"),
                String::from("."),
                String::from("-list"),
                String::from("/Users"),
                String::from("UniqueID"),
            ]));
            commands.push(os_argv(vec![
                String::from("/usr/bin/find"),
                String::from("/Users"),
                String::from("-maxdepth"),
                String::from("1"),
                String::from("-name"),
                account.clone(),
            ]));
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
        HelperOp::VerifyStageAccountAbsent { account, uid } => {
            let users = outputs.first().map(String::as_str).unwrap_or("");
            for line in users.lines() {
                let mut fields = line.split_whitespace();
                if fields.next() == Some(account.as_str()) {
                    return Err(anyhow!(
                        "stage account {account} (uid {uid}) still exists after removal"
                    ));
                }
            }
            if let Some(home) = outputs.get(1).filter(|value| !value.trim().is_empty()) {
                return Err(anyhow!("stage home {home} still exists after removal"));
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

fn stage_err(error: stage_core::error::StageError) -> anyhow::Error {
    anyhow!("{}: {}", error.code.as_str(), error.message)
}

const DEFAULT_STATE_DIR: &str = "/Library/Application Support/Stage/helper";
const MAX_CHANNEL_LINE_BYTES: usize = 64 * 1024;

fn state_dir_path(cli: &Cli) -> PathBuf {
    cli.state_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR))
}

fn require_root_state_dir(path: &Path) -> Result<()> {
    let uid = stage_platform::unix::current_uid().map_err(stage_err)?;
    stage_platform::store::create_private_dir_checked(path, uid).map_err(stage_err)?;
    Ok(())
}

fn approvals_store_path(state_dir: &Path) -> PathBuf {
    state_dir.join("helper-approvals.json")
}

fn baseline_path(state_dir: &Path, uid: u32) -> PathBuf {
    state_dir.join(format!("baseline-{uid}.json"))
}

fn read_approval_store(path: &Path) -> Result<HelperApprovalStore> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<HelperApprovalStore>(&text)
            .map_err(|error| anyhow!("parse helper approvals {}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(HelperApprovalStore::default())
        }
        Err(error) => Err(anyhow!("read helper approvals {}: {error}", path.display())),
    }
}

fn write_approval_store(path: &Path, store: &HelperApprovalStore) -> Result<()> {
    let mut text = serde_json::to_string_pretty(store)?;
    text.push('\n');
    if let Some(parent) = path.parent() {
        let uid = stage_platform::unix::current_uid().map_err(stage_err)?;
        stage_platform::store::create_private_dir_checked(parent, uid).map_err(stage_err)?;
    }
    stage_platform::store::write_atomic_private(path, text.as_bytes(), 0o600).map_err(stage_err)?;
    Ok(())
}

fn read_baseline(path: &Path) -> Result<HelperBaselineRecord> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| anyhow!("read baseline {}: {error}", path.display()))?;
    let record: HelperBaselineRecord = serde_json::from_str(&text)
        .map_err(|error| anyhow!("parse baseline {}: {error}", path.display()))?;
    if record.schema_version != 1 {
        return Err(anyhow!(
            "unsupported baseline schema {}",
            record.schema_version
        ));
    }
    Ok(record)
}

fn write_baseline(path: &Path, record: &HelperBaselineRecord) -> Result<()> {
    let mut text = serde_json::to_string_pretty(record)?;
    text.push('\n');
    if let Some(parent) = path.parent() {
        let uid = stage_platform::unix::current_uid().map_err(stage_err)?;
        stage_platform::store::create_private_dir_checked(parent, uid).map_err(stage_err)?;
    }
    stage_platform::store::write_atomic_private(path, text.as_bytes(), 0o600).map_err(stage_err)?;
    Ok(())
}

#[expect(
    clippy::result_large_err,
    reason = "channel response carries the planned helper summary"
)]
fn console_probe_checked() -> std::result::Result<ConsoleIdentity, HelperChannelResponse> {
    console_probe().map_err(|error| {
        let message = format!("{error:#}");
        HelperChannelResponse::failure(ErrorCode::PolicyConsoleUserTarget, message)
    })
}

fn classify_error(error: &anyhow::Error) -> ErrorCode {
    let message = format!("{error:#}");
    if message.contains("console user") {
        ErrorCode::PolicyConsoleUserTarget
    } else if message.contains("protected") {
        ErrorCode::PolicyProtectedLabel
    } else if message.contains("below 502")
        || message.contains("reserved account")
        || message.contains("invalid stage account")
    {
        ErrorCode::PolicyHelperOpUnapproved
    } else if message.contains("timed out") || message.contains("timeout") {
        ErrorCode::TimeoutOperation
    } else if message.contains("host.io") || message.contains("write") || message.contains("read ")
    {
        ErrorCode::HostIoError
    } else {
        ErrorCode::HostCommandFailed
    }
}

fn failure_from_error(error: anyhow::Error) -> HelperChannelResponse {
    let code = classify_error(&error);
    HelperChannelResponse::failure(code, format!("{error:#}"))
}

#[expect(
    clippy::result_large_err,
    reason = "channel response carries the planned helper summary"
)]
fn preview_for_channel(
    op: &HelperOp,
    now_unix: u64,
) -> std::result::Result<(HelperPlan, ConsoleIdentity), HelperChannelResponse> {
    let console = console_probe_checked()?;
    let plan = preview_helper_op(op.clone(), now_unix, Some(&console)).map_err(|error| {
        HelperChannelResponse::failure(
            classify_error(&anyhow!(error.to_string())),
            error.to_string(),
        )
    })?;
    Ok((plan, console))
}

fn launchctl_print_disabled_argv(uid: u32) -> Vec<String> {
    vec![
        String::from("/bin/launchctl"),
        String::from("print-disabled"),
        format!("gui/{uid}"),
    ]
}

fn execute_baseline_op(
    op: &HelperOp,
    state_dir: &Path,
    now_unix: u64,
) -> Result<(Vec<String>, String)> {
    match op {
        HelperOp::SnapshotBaseline { uid, .. } => {
            let argv = launchctl_print_disabled_argv(*uid);
            ensure_shell_free(std::slice::from_ref(&argv))?;
            let outputs = execute_commands(&[argv])?;
            let raw = outputs.first().cloned().unwrap_or_default();
            let disabled = parse_launchctl_disabled(&raw);
            ensure_protected_labels_enabled(&disabled).map_err(|message| anyhow!(message))?;
            let record = HelperBaselineRecord {
                schema_version: 1,
                uid: *uid,
                disabled_labels: disabled.clone(),
                snapshot_at_unix: now_unix,
            };
            let path = baseline_path(state_dir, *uid);
            write_baseline(&path, &record)?;
            let persisted = read_baseline(&path)?;
            if persisted.disabled_labels != disabled {
                return Err(anyhow!(
                    "baseline snapshot read-back did not match observed disabled labels"
                ));
            }
            Ok((
                outputs,
                format!(
                    "baseline snapshot for uid {uid} persisted with {} disabled label(s)",
                    disabled.len()
                ),
            ))
        }
        HelperOp::RestoreBaseline { uid, .. } => {
            let path = baseline_path(state_dir, *uid);
            let baseline = read_baseline(&path)?;
            let print_argv = launchctl_print_disabled_argv(*uid);
            ensure_shell_free(std::slice::from_ref(&print_argv))?;
            let first = execute_commands(std::slice::from_ref(&print_argv))?;
            let current = parse_launchctl_disabled(first.first().map(String::as_str).unwrap_or(""));
            let mut commands: Vec<Vec<String>> = Vec::new();
            for label in &baseline.disabled_labels {
                if !current.contains(label) {
                    commands.push(vec![
                        String::from("/bin/launchctl"),
                        String::from("disable"),
                        format!("gui/{uid}/{label}"),
                    ]);
                }
            }
            for label in &current {
                if !baseline.disabled_labels.contains(label) {
                    commands.push(vec![
                        String::from("/bin/launchctl"),
                        String::from("enable"),
                        format!("gui/{uid}/{label}"),
                    ]);
                }
            }
            ensure_shell_free(&commands)?;
            let mut outputs = first;
            if !commands.is_empty() {
                outputs.extend(execute_commands(&commands)?);
            }
            let after_outputs = execute_commands(std::slice::from_ref(&print_argv))?;
            let observed =
                parse_launchctl_disabled(after_outputs.first().map(String::as_str).unwrap_or(""));
            ensure_protected_labels_enabled(&observed).map_err(|message| anyhow!(message))?;
            let mut expected = baseline.disabled_labels.clone();
            expected.sort();
            if observed != expected {
                return Err(anyhow!(
                    "baseline restore verification failed for uid {uid}: observed disabled labels {observed:?}, expected {expected:?}"
                ));
            }
            outputs.extend(after_outputs);
            Ok((
                outputs,
                format!(
                    "baseline restored for uid {uid}; {} disabled label(s) match snapshot",
                    observed.len()
                ),
            ))
        }
        HelperOp::VerifyBaseline { uid, .. } => {
            let path = baseline_path(state_dir, *uid);
            let baseline = read_baseline(&path)?;
            let print_argv = launchctl_print_disabled_argv(*uid);
            ensure_shell_free(std::slice::from_ref(&print_argv))?;
            let outputs = execute_commands(&[print_argv])?;
            let observed =
                parse_launchctl_disabled(outputs.first().map(String::as_str).unwrap_or(""));
            ensure_protected_labels_enabled(&observed).map_err(|message| anyhow!(message))?;
            let mut expected = baseline.disabled_labels.clone();
            expected.sort();
            if observed != expected {
                return Err(anyhow!(
                    "baseline verification failed for uid {uid}: observed disabled labels {observed:?}, expected {expected:?}"
                ));
            }
            Ok((
                outputs,
                format!(
                    "baseline verified for uid {uid}: {} disabled label(s) match snapshot",
                    observed.len()
                ),
            ))
        }
        _ => Err(anyhow!("not a baseline operation")),
    }
}

fn execute_channel_op(
    op: &HelperOp,
    plan: &HelperPlan,
    state_dir: &Path,
    now_unix: u64,
) -> Result<(Vec<String>, String)> {
    if matches!(
        op,
        HelperOp::SnapshotBaseline { .. }
            | HelperOp::RestoreBaseline { .. }
            | HelperOp::VerifyBaseline { .. }
    ) {
        return execute_baseline_op(op, state_dir, now_unix);
    }
    let commands = underlying_commands(op);
    ensure_shell_free(&commands)?;
    let outputs = execute_commands(&commands)?;
    validate_execution(op, &outputs)?;
    Ok((outputs, plan.summary.clone()))
}

fn consume_approval(
    store: &mut HelperApprovalStore,
    approval_id: &str,
    op: &HelperOp,
    now_unix: u64,
) -> std::result::Result<(), (ErrorCode, String)> {
    let binding_digest = helper_op_binding_digest(op);
    let policy_digest = helper_policy_digest();
    let Some(record) = store
        .records
        .iter_mut()
        .find(|record| record.id == approval_id)
    else {
        return Err((
            ErrorCode::PolicyApprovalDenied,
            format!("approval {approval_id} is not in the root helper approval store"),
        ));
    };
    if record.used_at_unix.is_some() {
        return Err((
            ErrorCode::PolicyApprovalDenied,
            format!("approval {approval_id} was already used (single-use)"),
        ));
    }
    if now_unix >= record.expires_at_unix {
        return Err((
            ErrorCode::PolicyApprovalExpired,
            format!("approval {approval_id} is expired"),
        ));
    }
    if record.policy_digest != policy_digest {
        return Err((
            ErrorCode::PolicyApprovalDenied,
            format!("approval {approval_id} was bound to a different helper policy digest"),
        ));
    }
    if record.op_digest != binding_digest {
        return Err((
            ErrorCode::PolicyApprovalDenied,
            format!("approval {approval_id} is bound to a different operation or arguments"),
        ));
    }
    record.used_at_unix = Some(now_unix);
    Ok(())
}

fn handle_channel_request(
    request: HelperChannelRequest,
    state_dir: &Path,
    owner_uid: u32,
) -> HelperChannelResponse {
    if request.request_id.trim().is_empty() {
        return HelperChannelResponse::failure(
            ErrorCode::RequestInvalid,
            "helper channel request_id must not be empty",
        );
    }
    let now = now_unix();
    match request.action {
        HelperChannelAction::Plan { op } => {
            let (plan, _console) = match preview_for_channel(&op, now) {
                Ok(value) => value,
                Err(response) => return response,
            };
            HelperChannelResponse {
                ok: true,
                summary: Some(plan.summary.clone()),
                confirmation_phrase: helper_requires_approval(&op)
                    .then(|| approval_confirmation_phrase(&op)),
                plan: Some(plan),
                ..HelperChannelResponse::default()
            }
        }
        HelperChannelAction::Approve {
            op,
            ttl_secs,
            confirmation,
        } => {
            if ttl_secs == 0 || ttl_secs > 86_400 {
                return HelperChannelResponse::failure(
                    ErrorCode::ConfigUsageInvalid,
                    "approval ttl_secs must be between 1 and 86400",
                );
            }
            let (plan, _console) = match preview_for_channel(&op, now) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let phrase = approval_confirmation_phrase(&op);
            if confirmation.trim() != phrase {
                return HelperChannelResponse::failure(
                    ErrorCode::PolicyApprovalDenied,
                    format!("confirmation phrase mismatch; expected '{phrase}'"),
                );
            }
            let path = approvals_store_path(state_dir);
            let mut store = match read_approval_store(&path) {
                Ok(store) => store,
                Err(error) => return failure_from_error(error),
            };
            let id = format!("apr-{}-{}", now, store.records.len() + 1);
            let record = HelperApprovalRecord {
                id: id.clone(),
                op_digest: helper_op_binding_digest(&op),
                policy_digest: helper_policy_digest(),
                summary: plan.summary.clone(),
                approved_by_uid: owner_uid,
                created_at_unix: now,
                expires_at_unix: now.saturating_add(ttl_secs),
                used_at_unix: None,
            };
            store.schema_version = 1;
            store.records.push(record);
            if let Err(error) = write_approval_store(&path, &store) {
                return failure_from_error(error);
            }
            HelperChannelResponse {
                ok: true,
                summary: Some(format!(
                    "approval {id} recorded for {} (single-use)",
                    helper_op_kind(&op)
                )),
                approval_id: Some(id),
                confirmation_phrase: Some(phrase),
                ..HelperChannelResponse::default()
            }
        }
        HelperChannelAction::Execute { op, approval_id } => {
            if !cfg!(target_os = "macos") {
                return HelperChannelResponse::failure(
                    ErrorCode::CapabilityModeUnavailable,
                    "refusing --execute on non-macOS: stage-helper only executes on macOS",
                );
            }
            let (plan, console_before) = match preview_for_channel(&op, now) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let binding_digest = helper_op_binding_digest(&op);
            if helper_requires_approval(&op) {
                let Some(id) = approval_id
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
                else {
                    return HelperChannelResponse::failure(
                        ErrorCode::PolicyApprovalRequired,
                        "this helper operation requires an approval_id from the root helper approval store",
                    );
                };
                let path = approvals_store_path(state_dir);
                let mut store = match read_approval_store(&path) {
                    Ok(store) => store,
                    Err(error) => return failure_from_error(error),
                };
                if let Err((code, message)) = consume_approval(&mut store, id, &op, now) {
                    return HelperChannelResponse::failure(code, message);
                }
                if let Err(error) = write_approval_store(&path, &store) {
                    return failure_from_error(error);
                }
            }
            if helper_is_mutating(&op) && current_euid() != 0 {
                return HelperChannelResponse::failure(
                    ErrorCode::PolicyHelperOpUnapproved,
                    "mutating helper operations must run as root",
                );
            }
            let (outputs, detail) = match execute_channel_op(&op, &plan, state_dir, now) {
                Ok(value) => value,
                Err(error) => return failure_from_error(error),
            };
            let console_after = match console_probe() {
                Ok(console) => console,
                Err(error) => {
                    return HelperChannelResponse::failure(
                        ErrorCode::PolicyConsoleUserTarget,
                        format!("{error:#}"),
                    )
                }
            };
            if console_after != console_before {
                return HelperChannelResponse::failure(
                    ErrorCode::PolicyConsoleUserTarget,
                    "console user identity changed during helper execution",
                );
            }
            let receipt = HelperReceipt {
                op_kind: helper_op_kind(&op).to_owned(),
                op_digest: binding_digest,
                executed: true,
                verified: true,
                detail: detail.clone(),
                outputs,
                completed_at_unix: now_unix(),
            };
            HelperChannelResponse {
                ok: true,
                summary: Some(detail.clone()),
                receipt: Some(receipt),
                ..HelperChannelResponse::default()
            }
        }
    }
}

fn check_channel_socket_parent(socket: &Path) -> Result<()> {
    let parent = socket
        .parent()
        .ok_or_else(|| anyhow!("helper socket path has no parent directory"))?;
    let metadata = std::fs::symlink_metadata(parent)
        .map_err(|error| anyhow!("stat helper socket directory {}: {error}", parent.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(anyhow!(
            "helper socket parent {} must be a real directory",
            parent.display()
        ));
    }
    let current = stage_platform::unix::current_uid().map_err(stage_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != current || metadata.permissions().mode() & 0o022 != 0 {
            return Err(anyhow!(
                "helper socket directory {} must be owned by uid {current} and not group/world writable",
                parent.display()
            ));
        }
    }
    Ok(())
}

fn bind_helper_socket(socket: &Path) -> Result<UnixListener> {
    check_channel_socket_parent(socket)?;
    if let Some(identity) = stage_platform::unix::socket_identity(socket).map_err(stage_err)? {
        let current = stage_platform::unix::current_uid().map_err(stage_err)?;
        if identity.uid != current {
            return Err(anyhow!(
                "refusing to replace helper socket {} owned by uid {}",
                socket.display(),
                identity.uid
            ));
        }
        match UnixStream::connect(socket) {
            Ok(_) => {
                return Err(anyhow!(
                    "another helper already listens on {}",
                    socket.display()
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                stage_platform::store::remove_file_if_exists(socket).map_err(stage_err)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(anyhow!(
                    "cannot verify existing helper socket {}: {error}",
                    socket.display()
                ))
            }
        }
    }
    let listener = UnixListener::bind(socket)
        .map_err(|error| anyhow!("bind helper socket {}: {error}", socket.display()))?;
    stage_platform::unix::set_file_permissions(socket, 0o666).map_err(stage_err)?;
    Ok(listener)
}

fn serve_helper(cli: Cli) -> Result<i32> {
    if cfg!(target_os = "macos") && current_euid() != 0 {
        return Err(refusal("helper channel must run as root on macOS"));
    }
    let socket = cli
        .socket
        .clone()
        .ok_or_else(|| refusal("--serve requires --socket <path>"))?;
    let owner_uid = cli
        .owner_uid
        .ok_or_else(|| refusal("--serve requires --owner-uid <uid>"))?;
    let state_dir = state_dir_path(&cli);
    require_root_state_dir(&state_dir)?;
    let listener = bind_helper_socket(&socket)?;
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("stage-helper: accept failed: {error}");
                continue;
            }
        };
        let peer_uid = match stage_platform::unix::peer_uid(&stream) {
            Ok(uid) => uid,
            Err(error) => {
                if let Err(write_error) = write_channel_response(
                    &stream,
                    &HelperChannelResponse::failure(error.code, error.message),
                ) {
                    eprintln!("stage-helper: write peer error failed: {write_error}");
                }
                continue;
            }
        };
        if !stage_platform::unix::peer_allowed(peer_uid, owner_uid) {
            if let Err(write_error) = write_channel_response(
                &stream,
                &HelperChannelResponse::failure(
                    ErrorCode::PolicyPeerDenied,
                    format!(
                        "helper channel peer uid {peer_uid} does not match configured owner uid {owner_uid}"
                    ),
                ),
            ) {
                eprintln!("stage-helper: write peer denial failed: {write_error}");
            }
            continue;
        }
        if let Err(error) = stream.set_read_timeout(Some(Duration::from_secs(120))) {
            eprintln!("stage-helper: set channel read timeout failed: {error}");
            continue;
        }
        if let Err(error) = stream.set_write_timeout(Some(Duration::from_secs(120))) {
            eprintln!("stage-helper: set channel write timeout failed: {error}");
            continue;
        }
        let response = match read_channel_request(&stream) {
            Ok(request) => handle_channel_request(request, &state_dir, owner_uid),
            Err(error) => failure_from_error(error),
        };
        if let Err(error) = write_channel_response(&stream, &response) {
            eprintln!("stage-helper: write channel response failed: {error}");
        }
    }
    Ok(0)
}

fn read_channel_request(stream: &UnixStream) -> Result<HelperChannelRequest> {
    let read_stream = stream.try_clone()?;
    let mut reader = BufReader::new(read_stream);
    let mut line = String::new();
    let read = reader.read_line(&mut line)?;
    if read == 0 {
        return Err(anyhow!("helper channel closed without a request"));
    }
    if line.len() > MAX_CHANNEL_LINE_BYTES {
        return Err(anyhow!("helper channel request exceeds size limit"));
    }
    serde_json::from_str::<HelperChannelRequest>(line.trim())
        .map_err(|error| anyhow!("invalid helper channel request JSON: {error}"))
}

fn write_channel_response(
    stream: &UnixStream,
    response: &HelperChannelResponse,
) -> std::io::Result<()> {
    let text = serde_json::to_string(response)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let mut writer = stream;
    writer.write_all(text.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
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
    let now = now_unix();
    let console = console_probe()?;
    let plan = preview_helper_op(op, now, Some(&console))?;
    let commands = underlying_commands(&plan.op);
    ensure_shell_free(&commands)?;
    print_output(cli.json, &plan, &commands, true)?;
    Ok(0)
}

fn run(cli: Cli) -> Result<i32> {
    if cli.serve {
        return serve_helper(cli);
    }
    run_one_shot(cli)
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

#[cfg(test)]
mod approval_binding_tests {
    use super::*;

    fn record_for(id: &str, op: &HelperOp, now: u64, ttl: u64) -> HelperApprovalRecord {
        HelperApprovalRecord {
            id: id.to_owned(),
            op_digest: helper_op_binding_digest(op),
            policy_digest: helper_policy_digest(),
            summary: String::from("test"),
            approved_by_uid: 501,
            created_at_unix: now,
            expires_at_unix: now + ttl,
            used_at_unix: None,
        }
    }

    #[test]
    fn approval_is_bound_to_op_args_policy_expiry_and_single_use() {
        let op = HelperOp::RemoveStageAccount {
            account: String::from("smoke"),
            uid: 502,
        };
        let other_args = HelperOp::RemoveStageAccount {
            account: String::from("smoke"),
            uid: 503,
        };
        let mut store = HelperApprovalStore {
            schema_version: 1,
            records: vec![record_for("apr-1", &op, 1_000, 300)],
        };
        assert!(consume_approval(&mut store, "apr-1", &op, 1_001).is_ok());
        let used = consume_approval(&mut store, "apr-1", &op, 1_002).unwrap_err();
        assert_eq!(used.0, ErrorCode::PolicyApprovalDenied);
        assert!(used.1.contains("already used"));

        let mut wrong_op = HelperApprovalStore {
            schema_version: 1,
            records: vec![record_for("apr-2", &op, 1_000, 300)],
        };
        let mismatch = consume_approval(&mut wrong_op, "apr-2", &other_args, 1_001).unwrap_err();
        assert_eq!(mismatch.0, ErrorCode::PolicyApprovalDenied);
        assert!(mismatch.1.contains("different operation"));

        let mut wrong_policy = HelperApprovalStore {
            schema_version: 1,
            records: vec![record_for("apr-3", &op, 1_000, 300)],
        };
        wrong_policy.records[0].policy_digest = String::from("different");
        let policy = consume_approval(&mut wrong_policy, "apr-3", &op, 1_001).unwrap_err();
        assert_eq!(policy.0, ErrorCode::PolicyApprovalDenied);
        assert!(policy.1.contains("policy digest"));

        let mut expired = HelperApprovalStore {
            schema_version: 1,
            records: vec![record_for("apr-4", &op, 1_000, 10)],
        };
        let expired_error = consume_approval(&mut expired, "apr-4", &op, 1_010).unwrap_err();
        assert_eq!(expired_error.0, ErrorCode::PolicyApprovalExpired);
    }
}
