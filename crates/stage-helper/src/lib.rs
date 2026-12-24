//! Narrow allowlisted Stage privileged helper library: typed operation validation,
//! account-bound directory observation, root-channel request handling, single-use
//! approvals, persistent baseline restore/verify and shell-free command execution.

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{anyhow, Result};
use serde_json::json;

use stage_core::error::{ErrorCode, StageError};
use stage_core::helper::{
    ensure_protected_labels_enabled, helper_is_mutating, helper_op_account,
    helper_op_binding_digest, helper_op_kind, helper_op_uid, helper_policy_digest,
    helper_requires_approval, preview_helper_op, ConsoleIdentity, HelperApprovalRequest,
    HelperApprovalStore, HelperBaselineRecord, HelperChannelAction, HelperChannelRequest,
    HelperChannelResponse, HelperOp, HelperPlan, HelperReceipt,
};
use stage_macos::process::{CommandOutput, ProcessRunner};

pub const MAX_CHANNEL_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct HelperConfig {
    pub owner_uid: u32,
    pub stage_account: String,
    pub stage_uid: u32,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
}

impl HelperConfig {
    pub fn validate(&self) -> Result<()> {
        if self.owner_uid == 0 {
            return Err(anyhow!("configured owner uid must not be root"));
        }
        if self.stage_uid < 502 {
            return Err(anyhow!(
                "configured stage uid {} is below 502 (console/system accounts are protected)",
                self.stage_uid
            ));
        }
        if self.stage_uid == self.owner_uid {
            return Err(anyhow!(
                "configured stage uid {} must differ from console owner uid {}",
                self.stage_uid,
                self.owner_uid
            ));
        }
        if self.stage_account.is_empty()
            || !self
                .stage_account
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'))
        {
            return Err(anyhow!(
                "configured stage account '{}' is not a safe account name",
                self.stage_account
            ));
        }
        if !self.socket.is_absolute() || !self.state_dir.is_absolute() {
            return Err(anyhow!(
                "helper socket and state-dir paths must be absolute"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct HelperFailure {
    pub code: ErrorCode,
    pub message: String,
}

impl fmt::Display for HelperFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for HelperFailure {}

pub fn failure(code: ErrorCode, message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(HelperFailure {
        code,
        message: message.into(),
    })
}

fn os_argv(parts: Vec<String>) -> Vec<String> {
    parts
}

fn refusal(message: impl Into<String>) -> anyhow::Error {
    failure(ErrorCode::PolicyHelperOpUnapproved, message)
}

fn stage_failure(error: StageError) -> anyhow::Error {
    failure(
        error.code,
        format!("{}: {}", error.code.as_str(), error.message),
    )
}

/// Injectable host seam so helper policy/channel tests run in-process with fake directory-service
/// observations and peer/euid context instead of requiring root or real macOS accounts.
pub trait HelperHost: Send + Sync {
    fn is_macos(&self) -> bool;
    fn euid(&self) -> u32;
    fn now_unix(&self) -> u64;
    fn console(&self) -> Result<ConsoleIdentity>;
    fn run(&self, argv: &[String], timeout_ms: u64) -> Result<CommandOutput>;
}

pub struct SystemHost {
    clock: std::sync::Arc<dyn stage_engine::platform::Clock>,
    runner: stage_macos::SystemProcessRunner,
}

impl SystemHost {
    pub fn new() -> Self {
        let clock: std::sync::Arc<dyn stage_engine::platform::Clock> =
            std::sync::Arc::new(stage_engine::platform::SystemClock);
        Self {
            runner: stage_macos::SystemProcessRunner::new(clock.clone()),
            clock,
        }
    }
}

impl Default for SystemHost {
    fn default() -> Self {
        Self::new()
    }
}

impl HelperHost for SystemHost {
    fn is_macos(&self) -> bool {
        cfg!(target_os = "macos")
    }

    fn euid(&self) -> u32 {
        stage_platform::unix::current_uid().unwrap_or(1)
    }

    fn now_unix(&self) -> u64 {
        self.clock.now_unix()
    }

    fn console(&self) -> Result<ConsoleIdentity> {
        stage_macos::console::probe_console_identity(&self.runner).map_err(stage_failure)
    }

    fn run(&self, argv: &[String], timeout_ms: u64) -> Result<CommandOutput> {
        self.runner.run(argv, timeout_ms).map_err(stage_failure)
    }
}

fn run_text(host: &dyn HelperHost, argv: &[&str]) -> Result<String> {
    let owned: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
    let output = host.run(&owned, 5_000)?;
    if !output.success {
        return Err(failure(
            ErrorCode::HostCommandFailed,
            format!("read-only observation '{}' failed", argv.join(" ")),
        ));
    }
    Ok(output.stdout.trim().to_owned())
}

fn absent_text(output: &CommandOutput) -> bool {
    let combined = format!("{}\n{}", output.stdout, output.stderr).to_ascii_lowercase();
    combined.contains("no such user")
        || combined.contains("does not exist")
        || combined.contains("not found")
        || combined.contains("no such process")
}

fn parse_launchctl_disabled_text(output: &str) -> Result<Vec<String>> {
    stage_core::helper::parse_launchctl_disabled(output).map_err(|error| {
        failure(
            ErrorCode::HostCommandFailed,
            format!("parse launchctl print-disabled output: {error}"),
        )
    })
}

fn parse_id_uid_text(text: &str) -> std::result::Result<u32, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.lines().count() != 1 {
        return Err(format!(
            "expected one numeric id observation, got '{trimmed}'"
        ));
    }
    trimmed
        .parse::<u32>()
        .map_err(|_| format!("expected a numeric uid, got '{trimmed}'"))
}

fn parse_id_account_text(text: &str) -> std::result::Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.lines().count() != 1
        || trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | ':' | ',' | '\0'))
    {
        return Err(format!("expected one account name, got '{trimmed}'"));
    }
    Ok(trimmed.to_owned())
}

fn parse_id_groups_text(text: &str) -> std::result::Result<Vec<String>, String> {
    let groups: Vec<String> = text
        .split_whitespace()
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect();
    if groups.is_empty() {
        return Err(String::from("expected at least one group from id -Gn"));
    }
    for group in &groups {
        if !group
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '$' | '+' | '@'))
        {
            return Err(format!("invalid group token '{group}'"));
        }
    }
    Ok(groups)
}

fn parse_dscl_unique_id(output: &str) -> std::result::Result<u32, String> {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() != 1 {
        return Err(format!(
            "expected one UniqueID line from dscl, got {} line(s)",
            lines.len()
        ));
    }
    let Some(value) = lines[0].strip_prefix("UniqueID:") else {
        return Err(format!(
            "missing UniqueID: prefix in '{line}'",
            line = lines[0]
        ));
    };
    value
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("invalid UniqueID value '{}'", value.trim()))
}

fn parse_dscl_group_membership(output: &str) -> std::result::Result<Vec<String>, String> {
    let mut members = Vec::new();
    let mut saw_header = false;
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let Some(rest) = line.strip_prefix("GroupMembership:") else {
            return Err(format!(
                "expected GroupMembership: line from dscl, got '{line}'"
            ));
        };
        saw_header = true;
        for member in rest
            .split(|ch: char| ch.is_whitespace() || ch == ',')
            .filter(|token| !token.is_empty())
        {
            if !member
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '$' | '+'))
            {
                return Err(format!("invalid group member token '{member}'"));
            }
            members.push(member.to_owned());
        }
    }
    if !saw_header {
        return Err(String::from("missing GroupMembership: line from dscl"));
    }
    Ok(members)
}

fn parse_dscl_user_list(output: &str) -> std::result::Result<Vec<(String, u32)>, String> {
    let mut users = Vec::new();
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 2 {
            return Err(format!("expected '<account> <uid>' record, got '{line}'"));
        }
        let account = parse_id_account_text(fields[0])?;
        let uid = fields[1]
            .parse::<u32>()
            .map_err(|_| format!("invalid uid '{}' in user list", fields[1]))?;
        users.push((account, uid));
    }
    if users.is_empty() {
        return Err(String::from("empty dscl /Users list output"));
    }
    Ok(users)
}

fn parse_ps_uid_comm(output: &str) -> std::result::Result<Vec<(u32, String)>, String> {
    let mut processes = Vec::new();
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let mut parts = line.split_whitespace();
        let Some(uid_text) = parts.next() else {
            return Err(format!("truncated ps line '{line}'"));
        };
        let uid = uid_text
            .parse::<u32>()
            .map_err(|_| format!("invalid uid '{uid_text}' in ps output"))?;
        let comm = parts.collect::<Vec<_>>().join(" ");
        if comm.is_empty() {
            return Err(format!("missing command in ps line '{line}'"));
        }
        processes.push((uid, comm));
    }
    if processes.is_empty() {
        return Err(String::from("empty ps output"));
    }
    Ok(processes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountObservation {
    pub admin: bool,
}

/// Re-verify the configured stage account against directory service: name→uid, uid→name,
/// non-console and admin status. Admin membership is refused unless `allow_admin` is true
/// (only for an approved admin grant).
pub fn observe_stage_account_bound(
    host: &dyn HelperHost,
    account: &str,
    uid: u32,
    console: &ConsoleIdentity,
    allow_admin: bool,
) -> Result<AccountObservation> {
    if uid < 502 {
        return Err(failure(
            ErrorCode::PolicyHelperOpUnapproved,
            format!("stage uid {uid} is below 502"),
        ));
    }
    if account == console.account || uid == console.uid {
        return Err(failure(
            ErrorCode::PolicyConsoleUserTarget,
            format!("requested stage account '{account}' (uid {uid}) is the console user"),
        ));
    }
    let observed_uid = run_text(host, &["/usr/bin/id", "-u", account]).map_err(|_| {
        failure(
            ErrorCode::SessionAccountLocked,
            format!("configured stage account '{account}' is not present"),
        )
    })?;
    let observed_uid = parse_id_uid_text(&observed_uid).map_err(|error| {
        failure(
            ErrorCode::SessionAccountLocked,
            format!("stage account '{account}' uid observation is invalid: {error}"),
        )
    })?;
    if observed_uid != uid {
        return Err(failure(
            ErrorCode::SessionAccountLocked,
            format!(
                "stage account '{account}' observed uid {observed_uid} does not match configured {uid}"
            ),
        ));
    }
    let resolved_account =
        run_text(host, &["/usr/bin/id", "-un", &uid.to_string()]).map_err(|_| {
            failure(
                ErrorCode::SessionAccountLocked,
                format!("uid {uid} name could not be observed"),
            )
        })?;
    let resolved_account = parse_id_account_text(&resolved_account).map_err(|error| {
        failure(
            ErrorCode::SessionAccountLocked,
            format!("uid {uid} name observation is invalid: {error}"),
        )
    })?;
    if resolved_account != account {
        return Err(failure(
            ErrorCode::SessionAccountLocked,
            format!(
                "uid {uid} resolves to '{resolved_account}', not configured stage account '{account}'"
            ),
        ));
    }
    let groups = run_text(host, &["/usr/bin/id", "-Gn", account]).map_err(|_| {
        failure(
            ErrorCode::SessionAccountLocked,
            format!("stage account '{account}' group membership could not be observed"),
        )
    })?;
    let groups = parse_id_groups_text(&groups).map_err(|error| {
        failure(
            ErrorCode::HostCommandFailed,
            format!("stage account '{account}' group membership observation is invalid: {error}"),
        )
    })?;
    let admin = groups.iter().any(|group| group == "admin");
    if admin && !allow_admin {
        return Err(failure(
            ErrorCode::PolicyHelperOpUnapproved,
            format!("stage account '{account}' must not be a member of the admin group"),
        ));
    }
    Ok(AccountObservation { admin })
}

/// Observe that neither the account name nor uid currently exists.
pub fn observe_stage_account_absent(
    host: &dyn HelperHost,
    account: &str,
    uid: u32,
    console: &ConsoleIdentity,
) -> Result<()> {
    if account == console.account || uid == console.uid {
        return Err(failure(
            ErrorCode::PolicyConsoleUserTarget,
            format!("requested stage account '{account}' (uid {uid}) is the console user"),
        ));
    }
    let by_name = host.run(
        &[
            String::from("/usr/bin/id"),
            String::from("-u"),
            account.to_owned(),
        ],
        5_000,
    )?;
    if by_name.success {
        return Err(failure(
            ErrorCode::SessionAccountLocked,
            format!("stage account '{account}' already exists"),
        ));
    }
    if !absent_text(&by_name) {
        return Err(failure(
            ErrorCode::HostCommandFailed,
            format!("cannot verify stage account '{account}' absence"),
        ));
    }
    let by_uid = host.run(
        &[
            String::from("/usr/bin/id"),
            String::from("-un"),
            uid.to_string(),
        ],
        5_000,
    )?;
    if by_uid.success {
        return Err(failure(
            ErrorCode::SessionAccountLocked,
            format!("stage uid {uid} is already assigned to another account"),
        ));
    }
    if !absent_text(&by_uid) {
        return Err(failure(
            ErrorCode::HostCommandFailed,
            format!("cannot verify stage uid {uid} absence"),
        ));
    }
    Ok(())
}

/// Validate that an operation targets only the configured stage account/uid and console-distinct
/// identity, then re-verify directory-service state before execution.
pub fn preflight_stage_target(
    op: &HelperOp,
    config: &HelperConfig,
    host: &dyn HelperHost,
    console: &ConsoleIdentity,
) -> Result<()> {
    let uid = helper_op_uid(op);
    if uid != config.stage_uid {
        return Err(failure(
            ErrorCode::PolicyHelperOpUnapproved,
            format!(
                "operation uid {uid} does not match configured stage uid {}",
                config.stage_uid
            ),
        ));
    }
    if let Some(account) = helper_op_account(op) {
        if account != config.stage_account {
            return Err(failure(
                ErrorCode::PolicyHelperOpUnapproved,
                format!(
                    "operation account '{account}' does not match configured stage account '{}'",
                    config.stage_account
                ),
            ));
        }
    }
    if uid == console.uid
        || helper_op_account(op).is_some_and(|account| account == console.account)
        || config.stage_account == console.account
        || uid == console.uid
    {
        return Err(failure(
            ErrorCode::PolicyConsoleUserTarget,
            "refusing to operate on the console user",
        ));
    }
    match op {
        HelperOp::CreateStageAccount { account, .. }
        | HelperOp::VerifyStageAccountAbsent { account, .. } => {
            observe_stage_account_absent(host, account, uid, console)
        }
        HelperOp::RemoveStageAccount { account, .. } => {
            observe_stage_account_bound(host, account, uid, console, false).map(|_| ())
        }
        HelperOp::ApplyFirewallRules { .. } => observe_stage_account_bound(
            host,
            &config.stage_account,
            config.stage_uid,
            console,
            false,
        )
        .map(|_| ()),
        _ => {
            let account = helper_op_account(op).unwrap_or(&config.stage_account);
            observe_stage_account_bound(host, account, uid, console, false).map(|_| ())
        }
    }
}

fn post_verify_stage_target(
    op: &HelperOp,
    config: &HelperConfig,
    host: &dyn HelperHost,
    console: &ConsoleIdentity,
) -> Result<()> {
    match op {
        HelperOp::CreateStageAccount { account, admin, .. } => {
            let observed =
                observe_stage_account_bound(host, account, config.stage_uid, console, *admin)?;
            if observed.admin != *admin {
                return Err(failure(
                    ErrorCode::PolicyHelperOpUnapproved,
                    format!(
                        "stage account '{account}' admin membership observed={} expected={}",
                        observed.admin, admin
                    ),
                ));
            }
            Ok(())
        }
        HelperOp::RemoveStageAccount { account, .. }
        | HelperOp::VerifyStageAccountAbsent { account, .. } => {
            observe_stage_account_absent(host, account, config.stage_uid, console)
        }
        _ => Ok(()),
    }
}

fn classify_error(error: &anyhow::Error) -> ErrorCode {
    if let Some(host_error) = error.downcast_ref::<HelperFailure>() {
        return host_error.code;
    }
    let message = format!("{error:#}");
    if message.contains("console user") {
        ErrorCode::PolicyConsoleUserTarget
    } else if message.contains("protected") {
        ErrorCode::PolicyProtectedLabel
    } else if message.contains("below 502")
        || message.contains("reserved account")
        || message.contains("invalid stage account")
        || message.contains("configured stage")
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

pub fn failure_from_error(error: anyhow::Error) -> HelperChannelResponse {
    let code = classify_error(&error);
    HelperChannelResponse::failure(code, format!("{error:#}"))
}

fn state_dir_for(config: &HelperConfig) -> &Path {
    &config.state_dir
}

pub fn ensure_private_state_dir(config: &HelperConfig) -> Result<()> {
    let uid = stage_platform::unix::current_uid().map_err(stage_failure)?;
    stage_platform::store::create_private_dir_checked(&config.state_dir, uid).map_err(stage_failure)
}

pub fn approvals_store_path(state_dir: &Path) -> PathBuf {
    stage_core::helper::helper_approval_store_path(state_dir)
}

fn lock_approval_store(state_dir: &Path) -> Result<stage_platform::store::LockGuard> {
    stage_platform::store::lock_exclusive(&stage_core::helper::helper_approval_lock_path(state_dir))
        .map_err(stage_failure)
}

pub fn baseline_path(state_dir: &Path, uid: u32) -> PathBuf {
    state_dir.join(format!("baseline-{uid}.json"))
}

pub fn read_approval_store(path: &Path) -> Result<HelperApprovalStore> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<HelperApprovalStore>(&text)
            .map_err(|error| anyhow!("parse helper approvals {}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(HelperApprovalStore::default())
        }
        Err(error) => Err(anyhow!("read helper approvals {}: {error}", path.display())),
    }
}

pub fn write_approval_store(path: &Path, store: &HelperApprovalStore) -> Result<()> {
    let mut text = serde_json::to_string_pretty(store)?;
    text.push('\n');
    if let Some(parent) = path.parent() {
        let uid = stage_platform::unix::current_uid().map_err(stage_failure)?;
        stage_platform::store::create_private_dir_checked(parent, uid).map_err(stage_failure)?;
    }
    stage_platform::store::write_atomic_private(path, text.as_bytes(), 0o600)
        .map_err(stage_failure)?;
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
        let uid = stage_platform::unix::current_uid().map_err(stage_failure)?;
        stage_platform::store::create_private_dir_checked(parent, uid).map_err(stage_failure)?;
    }
    stage_platform::store::write_atomic_private(path, text.as_bytes(), 0o600)
        .map_err(stage_failure)?;
    Ok(())
}

fn execute_commands(host: &dyn HelperHost, commands: &[Vec<String>]) -> Result<Vec<String>> {
    ensure_shell_free(commands)?;
    let mut outputs = Vec::new();
    for argv in commands {
        let output = host.run(argv, 30_000)?;
        if !output.success {
            return Err(failure(
                ErrorCode::HostCommandFailed,
                format!(
                    "command failed ({}): {}",
                    output
                        .exit_code
                        .map(|code| code.to_string())
                        .unwrap_or_else(|| String::from("signal")),
                    argv.join(" ")
                ),
            ));
        }
        outputs.push(output.stdout);
    }
    Ok(outputs)
}

fn launchctl_print_disabled_argv(uid: u32) -> Vec<String> {
    vec![
        String::from("/bin/launchctl"),
        String::from("print-disabled"),
        format!("gui/{uid}"),
    ]
}

fn execute_baseline_op(
    host: &dyn HelperHost,
    op: &HelperOp,
    state_dir: &Path,
    now_unix: u64,
) -> Result<(Vec<String>, String)> {
    match op {
        HelperOp::SnapshotBaseline { uid, .. } => {
            let argv = launchctl_print_disabled_argv(*uid);
            ensure_shell_free(std::slice::from_ref(&argv))?;
            let outputs = execute_commands(host, &[argv])?;
            let raw = outputs.first().cloned().unwrap_or_default();
            let disabled = parse_launchctl_disabled_text(&raw)?;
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
            let first = execute_commands(host, std::slice::from_ref(&print_argv))?;
            let current =
                parse_launchctl_disabled_text(first.first().map(String::as_str).unwrap_or(""))?;
            let commands = stage_core::helper::baseline_restore_commands(
                *uid,
                &baseline.disabled_labels,
                &current,
            );
            ensure_shell_free(&commands)?;
            let mut outputs = first;
            if !commands.is_empty() {
                outputs.extend(execute_commands(host, &commands)?);
            }
            let after_outputs = execute_commands(host, std::slice::from_ref(&print_argv))?;
            let observed = parse_launchctl_disabled_text(
                after_outputs.first().map(String::as_str).unwrap_or(""),
            )?;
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
            let outputs = execute_commands(host, &[print_argv])?;
            let observed =
                parse_launchctl_disabled_text(outputs.first().map(String::as_str).unwrap_or(""))?;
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
                    "baseline verified for uid {uid}; {} disabled label(s) match snapshot",
                    observed.len()
                ),
            ))
        }
        _ => Err(anyhow!("not a baseline operation")),
    }
}

pub fn underlying_commands(op: &HelperOp) -> Vec<Vec<String>> {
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

pub fn ensure_shell_free_pub(commands: &[Vec<String>]) -> Result<()> {
    ensure_shell_free(commands)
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

pub fn validate_execution(op: &HelperOp, outputs: &[String]) -> Result<()> {
    match op {
        HelperOp::VerifyStageAccount { account, uid } => {
            let reported_uid_raw = outputs.first().map(String::as_str).unwrap_or("");
            let reported_uid = parse_id_uid_text(reported_uid_raw).map_err(|error| {
                failure(
                    ErrorCode::HostCommandFailed,
                    format!("parse id -u output for {account}: {error}"),
                )
            })?;
            if reported_uid != *uid {
                return Err(failure(
                    ErrorCode::SessionAccountLocked,
                    format!("stage account {account} uid mismatch: expected {uid}, found '{reported_uid}'"),
                ));
            }
            let unique_id = outputs.get(1).map(String::as_str).unwrap_or("");
            let observed_unique_id = parse_dscl_unique_id(unique_id).map_err(|error| {
                failure(
                    ErrorCode::HostCommandFailed,
                    format!("parse dscl UniqueID output for {account}: {error}"),
                )
            })?;
            if observed_unique_id != *uid {
                return Err(failure(
                    ErrorCode::SessionAccountLocked,
                    format!(
                        "stage account {account} directory-service UniqueID does not match {uid}"
                    ),
                ));
            }
            let membership = outputs.get(2).map(String::as_str).unwrap_or("");
            let members = parse_dscl_group_membership(membership).map_err(|error| {
                failure(
                    ErrorCode::HostCommandFailed,
                    format!("parse dscl GroupMembership output: {error}"),
                )
            })?;
            if members.iter().any(|member| member == account) {
                return Err(failure(
                    ErrorCode::PolicyHelperOpUnapproved,
                    format!("stage account {account} must not be a member of the admin group"),
                ));
            }
        }
        HelperOp::VerifyStageAccountAbsent { account, uid } => {
            let users = outputs.first().map(String::as_str).unwrap_or("");
            let parsed_users = parse_dscl_user_list(users).map_err(|error| {
                failure(
                    ErrorCode::HostCommandFailed,
                    format!("parse dscl /Users list output: {error}"),
                )
            })?;
            if parsed_users.iter().any(|(name, _)| name == account) {
                return Err(failure(
                    ErrorCode::CleanupVerificationFailed,
                    format!("stage account {account} (uid {uid}) still exists after removal"),
                ));
            }
            let home_output = outputs.get(1).map(String::as_str).unwrap_or("");
            if let Some(line) = home_output
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
            {
                if !line.starts_with("/Users/") || line.len() <= "/Users/".len() {
                    return Err(failure(
                        ErrorCode::HostCommandFailed,
                        format!("parse find stage-home output: unexpected line '{line}'"),
                    ));
                }
                return Err(failure(
                    ErrorCode::CleanupVerificationFailed,
                    format!("stage home {line} still exists after removal"),
                ));
            }
        }
        HelperOp::VerifyGoldenHome {
            golden_home_tag, ..
        } => {
            if outputs.len() != 2 {
                return Err(failure(
                    ErrorCode::HostCommandFailed,
                    format!(
                        "golden-home verification for {golden_home_tag} returned {} outputs, expected 2",
                        outputs.len()
                    ),
                ));
            }
            for (label, output) in ["golden-home", "stage-home"].iter().zip(outputs) {
                let line = output.trim();
                if line.is_empty() || line.lines().count() != 1 || !line.contains('/') {
                    return Err(failure(
                        ErrorCode::HostCommandFailed,
                        format!("parse ls -ld {label} output: malformed or truncated output"),
                    ));
                }
            }
        }
        HelperOp::LogoutStageSession { uid, .. } => {
            let processes = outputs.last().map(String::as_str).unwrap_or("");
            let parsed = parse_ps_uid_comm(processes).map_err(|error| {
                failure(
                    ErrorCode::HostCommandFailed,
                    format!("parse ps output after logout: {error}"),
                )
            })?;
            for (line_uid, comm) in parsed {
                if line_uid == *uid && comm.trim_end().ends_with("/loginwindow") {
                    return Err(failure(
                        ErrorCode::CleanupLogoutFailed,
                        format!("stage session for uid {uid} is still present after logout"),
                    ));
                }
            }
        }
        _ => {}
    }
    Ok(())
}
pub fn execute_channel_op(
    host: &dyn HelperHost,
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
        return execute_baseline_op(host, op, state_dir, now_unix);
    }
    let commands = underlying_commands(op);
    ensure_shell_free(&commands)?;
    let outputs = execute_commands(host, &commands)?;
    validate_execution(op, &outputs)?;
    Ok((outputs, plan.summary.clone()))
}

fn core_error_response(error: stage_core::Error) -> HelperChannelResponse {
    let message = error.to_string();
    let code = if message.contains("console user") {
        ErrorCode::PolicyConsoleUserTarget
    } else if message.contains("protected") {
        ErrorCode::PolicyProtectedLabel
    } else {
        ErrorCode::PolicyHelperOpUnapproved
    };
    HelperChannelResponse::failure(code, message)
}

#[expect(
    clippy::result_large_err,
    reason = "channel failure response carries plan details"
)]
fn preview_for_channel(
    op: &HelperOp,
    config: &HelperConfig,
    host: &dyn HelperHost,
    now_unix: u64,
) -> std::result::Result<(HelperPlan, ConsoleIdentity), HelperChannelResponse> {
    let console = host.console().map_err(failure_from_error)?;
    let plan =
        preview_helper_op(op.clone(), now_unix, Some(&console)).map_err(core_error_response)?;
    preflight_stage_target(op, config, host, &console).map_err(failure_from_error)?;
    Ok((plan, console))
}

/// Consume exactly one unused, unexpired approval record bound to the operation + normalized
/// arguments + current helper policy digest. Persisted as used before any side effect.
pub fn consume_matching_approval(
    store: &mut HelperApprovalStore,
    op: &HelperOp,
    now_unix: u64,
) -> std::result::Result<(), (ErrorCode, String)> {
    let digest = helper_op_binding_digest(op);
    let policy = helper_policy_digest();
    let Some(index) = store.records.iter().position(|record| {
        record.op_digest == digest
            && record.policy_digest == policy
            && record.used_at_unix.is_none()
    }) else {
        return Err((
            ErrorCode::PolicyApprovalRequired,
            format!(
                "no unused approval is bound to digest {digest}; an owner must run `sudo stage-install approve {digest}`"
            ),
        ));
    };
    if now_unix >= store.records[index].expires_at_unix {
        return Err((
            ErrorCode::PolicyApprovalExpired,
            format!("approval bound to digest {digest} is expired"),
        ));
    }
    store.records[index].used_at_unix = Some(now_unix);
    Ok(())
}

fn peer_authorized(peer_uid: u32, owner_uid: u32) -> bool {
    stage_platform::unix::peer_allowed(peer_uid, owner_uid) || peer_uid == 0
}

/// Handle one typed helper channel request. `peer_uid` is supplied by the socket accept path
/// (or by in-process tests) and must match the configured owner uid (root is also allowed for
/// read-only installer status ping). There is intentionally no approval action on the channel.
pub fn handle_channel_request(
    request: HelperChannelRequest,
    config: &HelperConfig,
    host: &dyn HelperHost,
    peer_uid: u32,
) -> HelperChannelResponse {
    if !peer_authorized(peer_uid, config.owner_uid) {
        return HelperChannelResponse::failure(
            ErrorCode::PolicyPeerDenied,
            format!(
                "helper channel peer uid {peer_uid} does not match configured owner uid {}",
                config.owner_uid
            ),
        );
    }
    if let Err(error) = config.validate() {
        return failure_from_error(error);
    }
    if request.request_id.trim().is_empty() {
        return HelperChannelResponse::failure(
            ErrorCode::RequestInvalid,
            "helper channel request_id must not be empty",
        );
    }
    let now = host.now_unix();
    match request.action {
        HelperChannelAction::Ping => HelperChannelResponse {
            ok: true,
            summary: Some(String::from("helper channel serving")),
            policy_digest: Some(helper_policy_digest()),
            stage_account: Some(config.stage_account.clone()),
            stage_uid: Some(config.stage_uid),
            ..HelperChannelResponse::default()
        },
        HelperChannelAction::Plan { op } => {
            let (plan, _console) = match preview_for_channel(&op, config, host, now) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let mut approval_digest = None;
            let mut approval_request = None;
            if helper_requires_approval(&op) {
                let request = HelperApprovalRequest::from_plan(&op, &plan, now);
                let path = approvals_store_path(state_dir_for(config));
                let _lock = match lock_approval_store(state_dir_for(config)) {
                    Ok(lock) => lock,
                    Err(error) => return failure_from_error(error),
                };
                let mut store = match read_approval_store(&path) {
                    Ok(store) => store,
                    Err(error) => return failure_from_error(error),
                };
                store.schema_version = 1;
                store.pending.retain(|pending| {
                    pending.digest != request.digest && pending.expires_at_unix > now
                });
                store.pending.push(request.clone());
                if let Err(error) = write_approval_store(&path, &store) {
                    return failure_from_error(error);
                }
                drop(_lock);
                approval_digest = Some(request.digest.clone());
                approval_request = Some(request);
            }
            HelperChannelResponse {
                ok: true,
                summary: Some(plan.summary.clone()),
                approval_digest,
                approval_request,
                policy_digest: Some(helper_policy_digest()),
                stage_account: Some(config.stage_account.clone()),
                stage_uid: Some(config.stage_uid),
                plan: Some(plan),
                ..HelperChannelResponse::default()
            }
        }
        HelperChannelAction::Execute { op } => {
            if !host.is_macos() {
                return HelperChannelResponse::failure(
                    ErrorCode::CapabilityModeUnavailable,
                    "refusing --execute on non-macOS: stage-helper only executes on macOS",
                );
            }
            let (plan, console_before) = match preview_for_channel(&op, config, host, now) {
                Ok(value) => value,
                Err(response) => return response,
            };
            if helper_is_mutating(&op) && host.euid() != 0 {
                return HelperChannelResponse::failure(
                    ErrorCode::PolicyHelperOpUnapproved,
                    "mutating helper operations must run as root",
                );
            }
            let binding_digest = helper_op_binding_digest(&op);
            if helper_requires_approval(&op) {
                let path = approvals_store_path(state_dir_for(config));
                let _lock = match lock_approval_store(state_dir_for(config)) {
                    Ok(lock) => lock,
                    Err(error) => return failure_from_error(error),
                };
                let mut store = match read_approval_store(&path) {
                    Ok(store) => store,
                    Err(error) => return failure_from_error(error),
                };
                if let Err((code, message)) = consume_matching_approval(&mut store, &op, now) {
                    return HelperChannelResponse::failure(code, message);
                }
                if let Err(error) = write_approval_store(&path, &store) {
                    return failure_from_error(error);
                }
                drop(_lock);
            }
            let (outputs, detail) =
                match execute_channel_op(host, &op, &plan, state_dir_for(config), now) {
                    Ok(value) => value,
                    Err(error) => return failure_from_error(error),
                };
            if let Err(error) = post_verify_stage_target(&op, config, host, &console_before) {
                return failure_from_error(error);
            }
            let console_after = match host.console() {
                Ok(console) => console,
                Err(error) => return failure_from_error(error),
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
                completed_at_unix: host.now_unix(),
            };
            HelperChannelResponse {
                ok: true,
                summary: Some(detail),
                policy_digest: Some(helper_policy_digest()),
                stage_account: Some(config.stage_account.clone()),
                stage_uid: Some(config.stage_uid),
                receipt: Some(receipt),
                ..HelperChannelResponse::default()
            }
        }
    }
}

fn check_channel_socket_parent(socket: &Path, euid: u32) -> Result<()> {
    let parent = socket.parent().ok_or_else(|| {
        failure(
            ErrorCode::ConfigUsageInvalid,
            "helper socket path has no parent directory",
        )
    })?;
    let metadata = std::fs::symlink_metadata(parent).map_err(|error| {
        failure(
            ErrorCode::HostIoError,
            format!("stat helper socket directory {}: {error}", parent.display()),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(failure(
            ErrorCode::PolicyPeerDenied,
            format!(
                "helper socket parent {} must be a real directory",
                parent.display()
            ),
        ));
    }
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if metadata.uid() != euid || metadata.permissions().mode() & 0o022 != 0 {
        return Err(failure(
            ErrorCode::PolicyPeerDenied,
            format!(
                "helper socket directory {} must be owned by uid {euid} and not group/world writable",
                parent.display()
            ),
        ));
    }
    Ok(())
}

/// Bind the helper control socket inside a root-only directory, owner-only 0600, owned by the
/// configured owner uid (so only that owner can connect; root bypasses permissions).
pub fn bind_helper_socket(socket: &Path, owner_uid: u32, euid: u32) -> Result<UnixListener> {
    check_channel_socket_parent(socket, euid)?;
    if let Some(identity) = stage_platform::unix::socket_identity(socket).map_err(stage_failure)? {
        if identity.uid != owner_uid && identity.uid != euid {
            return Err(failure(
                ErrorCode::PolicyPeerDenied,
                format!(
                    "refusing to replace helper socket {} owned by uid {}",
                    socket.display(),
                    identity.uid
                ),
            ));
        }
        match UnixStream::connect(socket) {
            Ok(_) => {
                return Err(failure(
                    ErrorCode::DaemonBusy,
                    format!("another helper already listens on {}", socket.display()),
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                stage_platform::store::remove_file_if_exists(socket).map_err(stage_failure)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(failure(
                    ErrorCode::HostIoError,
                    format!(
                        "cannot verify existing helper socket {}: {error}",
                        socket.display()
                    ),
                ))
            }
        }
    }
    // Bind under a private temporary name, set mode/owner while unreachable, then atomically
    // rename into place so there is never a window with default permissive socket permissions.
    static SOCKET_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = SOCKET_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let temp = socket.with_file_name(format!(".st{:x}-{:x}.sock", std::process::id(), seq));
    stage_platform::store::remove_file_if_exists(&temp).map_err(stage_failure)?;
    let listener = UnixListener::bind(&temp).map_err(|error| {
        failure(
            ErrorCode::HostIoError,
            format!("bind helper socket {}: {error}", socket.display()),
        )
    })?;
    if let Err(error) = stage_platform::unix::set_file_permissions(&temp, 0o600) {
        remove_temp_socket(&temp);
        return Err(stage_failure(error));
    }
    if euid != owner_uid {
        if let Err(error) = std::os::unix::fs::chown(&temp, Some(owner_uid), None) {
            remove_temp_socket(&temp);
            return Err(failure(
                ErrorCode::HostIoError,
                format!(
                    "unable to set owner of helper socket {} to uid {owner_uid}: {error}",
                    socket.display()
                ),
            ));
        }
    }
    if let Err(error) = stage_platform::store::rename_file(&temp, socket) {
        remove_temp_socket(&temp);
        return Err(failure(
            error.code,
            format!(
                "unable to commit helper socket {} atomically: {}",
                socket.display(),
                error.message
            ),
        ));
    }
    Ok(listener)
}

fn remove_temp_socket(path: &Path) {
    if let Err(error) = stage_platform::store::remove_file_if_exists(path) {
        eprintln!(
            "stage-helper: failed to remove temporary socket {}: {}",
            path.display(),
            error.message
        );
    }
}

pub fn read_channel_request_bounded(stream: &UnixStream) -> Result<HelperChannelRequest> {
    let read_stream = stream.try_clone()?;
    let mut reader = BufReader::new(read_stream.take((MAX_CHANNEL_LINE_BYTES + 1) as u64));
    let mut line = Vec::new();
    let read = reader.read_until(b'\n', &mut line)?;
    if read == 0 {
        return Err(failure(
            ErrorCode::RequestInvalid,
            "helper channel closed without a request",
        ));
    }
    if line.len() > MAX_CHANNEL_LINE_BYTES || !line.ends_with(b"\n") {
        return Err(failure(
            ErrorCode::RequestInvalid,
            "helper channel request exceeds size limit or has no frame terminator",
        ));
    }
    let text = std::str::from_utf8(&line).map_err(|_| {
        failure(
            ErrorCode::RequestInvalid,
            "helper channel request is not UTF-8",
        )
    })?;
    serde_json::from_str::<HelperChannelRequest>(text.trim()).map_err(|error| {
        failure(
            ErrorCode::RequestInvalid,
            format!("invalid helper channel request JSON: {error}"),
        )
    })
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

pub fn serve_channel(config: &HelperConfig, host: &dyn HelperHost) -> Result<()> {
    config.validate()?;
    ensure_private_state_dir(config)?;
    let euid = host.euid();
    let listener = bind_helper_socket(&config.socket, config.owner_uid, euid)?;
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
        if !peer_authorized(peer_uid, config.owner_uid) {
            if let Err(write_error) = write_channel_response(
                &stream,
                &HelperChannelResponse::failure(
                    ErrorCode::PolicyPeerDenied,
                    format!(
                        "helper channel peer uid {peer_uid} does not match configured owner uid {}",
                        config.owner_uid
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
        let response = match read_channel_request_bounded(&stream) {
            Ok(request) => handle_channel_request(request, config, host, peer_uid),
            Err(error) => failure_from_error(error),
        };
        if let Err(error) = write_channel_response(&stream, &response) {
            eprintln!("stage-helper: write channel response failed: {error}");
        }
    }
    Ok(())
}

pub fn print_dry_run_plan(
    json_mode: bool,
    plan: &HelperPlan,
    commands: &[Vec<String>],
) -> Result<()> {
    let value = json!({
        "ok": true,
        "dry_run": true,
        "platform": if cfg!(target_os = "macos") { "macos" } else { "non_macos" },
        "op": &plan.op,
        "summary": plan.summary,
        "approval_id": plan.approval_id,
        "requires_approval": plan.requires_approval,
        "approval_digest": helper_requires_approval(&plan.op).then(|| helper_op_binding_digest(&plan.op)),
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
        println!("dry-run: {}", plan.summary);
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
