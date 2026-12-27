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
    ensure_protected_labels_enabled, helper_actions_with_context, helper_approval_digest,
    helper_is_mutating, helper_op_account, helper_op_binding_digest, helper_op_kind, helper_op_uid,
    helper_policy_digest, helper_requires_approval, preview_helper_op_with_context,
    ConsoleIdentity, HelperApprovalRecord, HelperApprovalRequest, HelperApprovalStore,
    HelperBaselineRecord, HelperChannelAction, HelperChannelRequest, HelperChannelResponse,
    HelperOp, HelperPlan, HelperReceipt, HELPER_INTERNAL_PROGRAM,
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
            || self.stage_account.len() > stage_core::helper::MAX_ACCOUNT_LEN
            || !self
                .stage_account
                .chars()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'))
        {
            return Err(anyhow!(
                "configured stage account '{}' is not a safe account name (1-{} chars)",
                self.stage_account,
                stage_core::helper::MAX_ACCOUNT_LEN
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
    fn euid(&self) -> Result<u32>;
    fn now_unix(&self) -> u64;
    fn console(&self) -> Result<ConsoleIdentity>;
    fn run(&self, argv: &[String], timeout_ms: u64) -> Result<CommandOutput>;
    fn run_as_uid(
        &self,
        argv: &[String],
        timeout_ms: u64,
        uid: u32,
        gid: u32,
    ) -> Result<CommandOutput>;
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

    fn euid(&self) -> Result<u32> {
        stage_platform::unix::current_uid().map_err(stage_failure)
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

    fn run_as_uid(
        &self,
        argv: &[String],
        timeout_ms: u64,
        uid: u32,
        gid: u32,
    ) -> Result<CommandOutput> {
        self.runner
            .run_as_uid(argv, timeout_ms, uid, gid)
            .map_err(stage_failure)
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
    // The configured owner is protected whatever the console observation says.
    if uid == config.owner_uid {
        return Err(failure(
            ErrorCode::PolicyConsoleUserTarget,
            "refusing to operate on the console user (configured owner)",
        ));
    }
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

pub fn read_baseline_snapshot(state_dir: &Path, uid: u32) -> Result<HelperBaselineRecord> {
    read_baseline(&baseline_path(state_dir, uid))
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

/// Per-operation allowlist for `run-as-uid` helper commands: only `SeedTccApproval` uses
/// `run-as-uid`, and only for `/usr/bin/sqlite3` as its own validated stage uid and group `staff`.
#[derive(Debug, Clone, Copy)]
enum RunAsUidPolicy {
    None,
    SeedTcc { uid: u32 },
}

impl RunAsUidPolicy {
    fn for_op(op: &HelperOp) -> Self {
        match op {
            HelperOp::SeedTccApproval { uid, .. } => Self::SeedTcc { uid: *uid },
            _ => Self::None,
        }
    }

    fn allows(self, uid: u32, group: &str, inner: &[String]) -> bool {
        match self {
            Self::None => false,
            Self::SeedTcc { uid: expected_uid } => {
                uid == expected_uid
                    && group == "staff"
                    && inner.first().map(String::as_str) == Some("/usr/bin/sqlite3")
            }
        }
    }
}

fn execute_run_as_uid_action(
    host: &dyn HelperHost,
    argv: &[String],
    policy: RunAsUidPolicy,
) -> Result<CommandOutput> {
    if argv.len() < 9 || argv[2] != "--uid" || argv[4] != "--group" || argv[6] != "--" {
        return Err(refusal(format!(
            "malformed run-as-uid helper action: {argv:?}"
        )));
    }
    let uid = argv[3]
        .parse::<u32>()
        .map_err(|_| refusal(format!("invalid run-as-uid uid in helper action: {argv:?}")))?;
    if uid < 502 {
        return Err(refusal(format!(
            "run-as-uid helper action refuses uid below 502: {uid}"
        )));
    }
    let group = &argv[5];
    if group != "staff" {
        return Err(refusal(format!(
            "run-as-uid helper action only allows group 'staff', got '{group}'"
        )));
    }
    let gid = stage_platform::unix::group_gid(group).map_err(stage_failure)?;
    let inner = &argv[7..];
    if !policy.allows(uid, group, inner) {
        let message = match policy {
            RunAsUidPolicy::SeedTcc { .. } => format!(
                "run-as-uid helper action only allows /usr/bin/sqlite3 for expected stage uid, got {inner:?}"
            ),
            RunAsUidPolicy::None => {
                format!("run-as-uid helper action is not allowed for this operation: {inner:?}")
            }
        };
        return Err(refusal(message));
    }
    ensure_shell_free(std::slice::from_ref(&inner.to_vec()))?;
    host.run_as_uid(inner, 30_000, uid, gid)
}

fn execute_commands(
    host: &dyn HelperHost,
    commands: &[Vec<String>],
    policy: RunAsUidPolicy,
) -> Result<Vec<String>> {
    ensure_shell_free(commands)?;
    let mut outputs = Vec::new();
    for argv in commands {
        let output = if argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM) {
            let verb = argv.get(1).map(String::as_str).unwrap_or("");
            if verb != "run-as-uid" {
                return Err(refusal(format!(
                    "unsupported internal helper action '{verb}'"
                )));
            }
            execute_run_as_uid_action(host, argv, policy)?
        } else {
            host.run(argv, 30_000)?
        };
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

fn execute_baseline_op(
    host: &dyn HelperHost,
    op: &HelperOp,
    plan: &HelperPlan,
    state_dir: &Path,
    now_unix: u64,
) -> Result<(Vec<String>, String)> {
    let commands = &plan.details.commands;
    let initial = commands
        .first()
        .ok_or_else(|| refusal("baseline helper plan missing its launchctl observation command"))?;
    match op {
        HelperOp::SnapshotBaseline { uid, .. } => {
            ensure_shell_free(std::slice::from_ref(initial))?;
            let outputs =
                execute_commands(host, std::slice::from_ref(initial), RunAsUidPolicy::None)?;
            let raw = match outputs.first() {
                Some(output) => output.clone(),
                None => String::new(),
            };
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
            ensure_shell_free(commands)?;
            let outputs = execute_commands(host, commands, RunAsUidPolicy::None)?;
            let observed =
                parse_launchctl_disabled_text(outputs.last().map(String::as_str).unwrap_or(""))?;
            ensure_protected_labels_enabled(&observed).map_err(|message| anyhow!(message))?;
            let mut expected = baseline.disabled_labels.clone();
            expected.sort();
            expected.dedup();
            if observed != expected {
                return Err(anyhow!(
                    "baseline restore verification failed for uid {uid}: observed disabled labels {observed:?}, expected {expected:?}"
                ));
            }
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
            ensure_shell_free(std::slice::from_ref(initial))?;
            let outputs =
                execute_commands(host, std::slice::from_ref(initial), RunAsUidPolicy::None)?;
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

/// Compatibility alias for the single canonical action builder in stage-core.
pub fn underlying_commands(op: &HelperOp) -> Vec<Vec<String>> {
    match stage_core::helper::helper_actions(op, None) {
        Ok(details) => details.commands,
        Err(_) => Vec::new(),
    }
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

const MAX_PREF_PLIST_BYTES: usize = 4 * 1024 * 1024;

fn input_value_to_plist(value: &stage_core::helper::InputValue) -> Result<plist::Value> {
    use stage_core::helper::InputValue;
    match value {
        InputValue::Bool(flag) => Ok(plist::Value::Boolean(*flag)),
        InputValue::Int(number) => Ok(plist::Value::Integer((*number).into())),
        InputValue::Real(text) => {
            let parsed = text.parse::<f64>().map_err(|error| {
                refusal(format!("invalid real preference value {text:?}: {error}"))
            })?;
            if !parsed.is_finite() {
                return Err(refusal(format!(
                    "non-finite real preference value {text:?}"
                )));
            }
            Ok(plist::Value::Real(parsed))
        }
    }
}

fn plist_values_match(want: &stage_core::helper::InputValue, got: &plist::Value) -> bool {
    use stage_core::helper::InputValue;
    match (want, got) {
        (InputValue::Bool(a), plist::Value::Boolean(b)) => a == b,
        (InputValue::Int(a), plist::Value::Integer(b)) => b.as_signed() == Some(*a),
        (InputValue::Real(text), plist::Value::Real(b)) => text
            .parse::<f64>()
            .is_ok_and(|a| a.is_finite() && b.is_finite() && (a - b).abs() == 0.0),
        _ => false,
    }
}

fn encode_plist_dict(dict: &plist::Dictionary) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    plist::Value::Dictionary(dict.clone())
        .to_writer_xml(&mut bytes)
        .map_err(|error| {
            failure(
                ErrorCode::HostIoError,
                format!("encode mirrored preferences plist: {error}"),
            )
        })?;
    Ok(bytes)
}

fn decode_plist_dict(bytes: &[u8], file_name: &str) -> Result<plist::Dictionary> {
    let value = plist::Value::from_reader(std::io::Cursor::new(bytes)).map_err(|error| {
        failure(
            ErrorCode::HostIoError,
            format!("parse existing preferences plist '{file_name}': {error}"),
        )
    })?;
    value.into_dictionary().ok_or_else(|| {
        failure(
            ErrorCode::HostIoError,
            format!("existing preferences plist '{file_name}' is not a dictionary"),
        )
    })
}

/// Apply mirrored input preferences under `home/Library/Preferences` using FD-anchored,
/// no-follow atomic writes owned by `uid:gid` (mode `0600`) with exact read-back verification.
pub fn mirror_input_prefs_to_home(
    home: &Path,
    uid: u32,
    gid: u32,
    host_uuid: &str,
    prefs: &[stage_core::helper::InputPref],
) -> Result<()> {
    use stage_core::helper::{valid_host_uuid, InputTarget};
    use stage_platform::secure_fs::{
        open_owned_dir_nofollow, read_regular_file_at_nofollow,
        write_atomic_regular_file_at_nofollow,
    };
    use std::collections::BTreeMap;

    if !valid_host_uuid(host_uuid) {
        return Err(refusal(format!("invalid host uuid {host_uuid:?}")));
    }
    let mut domains: BTreeMap<String, Vec<&stage_core::helper::InputPref>> = BTreeMap::new();
    let mut global = Vec::new();
    let mut global_by_host = Vec::new();
    for pref in prefs {
        match &pref.target {
            InputTarget::Domain(domain) => domains.entry(domain.clone()).or_default().push(pref),
            InputTarget::Global => global.push(pref),
            InputTarget::GlobalByHost => global_by_host.push(pref),
        }
    }
    if domains.is_empty() && global.is_empty() && global_by_host.is_empty() {
        return Ok(());
    }
    let prefs_fd = open_owned_dir_nofollow(home, &["Library", "Preferences"], uid, gid, 0o700)
        .map_err(stage_failure)?;

    // Whole domain files replace stale keys from prior stage settings.
    for (domain, entries) in &domains {
        if !stage_core::helper::INPUT_DOMAINS.contains(&domain.as_str()) {
            return Err(refusal(format!("input domain {domain:?} is not mirrored")));
        }
        let file_name = format!("{domain}.plist");
        let mut dict = plist::Dictionary::new();
        for pref in entries {
            dict.insert(pref.key.clone(), input_value_to_plist(&pref.value)?);
        }
        let encoded = encode_plist_dict(&dict)?;
        write_atomic_regular_file_at_nofollow(&prefs_fd, &file_name, &encoded, uid, gid, 0o600)
            .map_err(stage_failure)?;
        let read_back =
            read_regular_file_at_nofollow(&prefs_fd, &file_name, uid, MAX_PREF_PLIST_BYTES)
                .map_err(stage_failure)?
                .ok_or_else(|| {
                    failure(
                        ErrorCode::HostCommandFailed,
                        format!("mirrored domain plist '{file_name}' missing after write"),
                    )
                })?;
        let parsed = decode_plist_dict(&read_back, &file_name)?;
        if parsed.len() != entries.len() {
            return Err(failure(
                ErrorCode::HostCommandFailed,
                format!(
                    "mirrored domain plist '{file_name}' has {} keys, expected {}",
                    parsed.len(),
                    entries.len()
                ),
            ));
        }
        for pref in entries {
            let matches = parsed
                .get(&pref.key)
                .is_some_and(|value| plist_values_match(&pref.value, value));
            if !matches {
                return Err(failure(
                    ErrorCode::HostCommandFailed,
                    format!(
                        "input preference {} in '{file_name}' did not match mirrored value on read-back",
                        pref.key
                    ),
                ));
            }
        }
    }

    let merge_and_verify = |dir_fd: &std::os::fd::OwnedFd,
                            file_name: &str,
                            entries: &[&stage_core::helper::InputPref]|
     -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut dict =
            match read_regular_file_at_nofollow(dir_fd, file_name, uid, MAX_PREF_PLIST_BYTES)
                .map_err(stage_failure)?
            {
                Some(existing) => decode_plist_dict(&existing, file_name)?,
                None => plist::Dictionary::new(),
            };
        for pref in entries {
            if !stage_core::helper::INPUT_GLOBAL_KEYS.contains(&pref.key.as_str()) {
                return Err(refusal(format!(
                    "global input key {:?} is not mirrored",
                    pref.key
                )));
            }
            dict.insert(pref.key.clone(), input_value_to_plist(&pref.value)?);
        }
        let encoded = encode_plist_dict(&dict)?;
        write_atomic_regular_file_at_nofollow(dir_fd, file_name, &encoded, uid, gid, 0o600)
            .map_err(stage_failure)?;
        let read_back = read_regular_file_at_nofollow(dir_fd, file_name, uid, MAX_PREF_PLIST_BYTES)
            .map_err(stage_failure)?
            .ok_or_else(|| {
                failure(
                    ErrorCode::HostCommandFailed,
                    format!("mirrored plist '{file_name}' missing after write"),
                )
            })?;
        let parsed = decode_plist_dict(&read_back, file_name)?;
        for pref in entries {
            let matches = parsed
                .get(&pref.key)
                .is_some_and(|value| plist_values_match(&pref.value, value));
            if !matches {
                return Err(failure(
                    ErrorCode::HostCommandFailed,
                    format!(
                        "input preference {} in '{file_name}' did not match mirrored value on read-back",
                        pref.key
                    ),
                ));
            }
        }
        Ok(())
    };

    merge_and_verify(&prefs_fd, ".GlobalPreferences.plist", &global)?;
    if !global_by_host.is_empty() {
        let by_host_fd =
            open_owned_dir_nofollow(home, &["Library", "Preferences", "ByHost"], uid, gid, 0o700)
                .map_err(stage_failure)?;
        merge_and_verify(
            &by_host_fd,
            &format!(".GlobalPreferences.{host_uuid}.plist"),
            &global_by_host,
        )?;
    }
    Ok(())
}

pub fn validate_execution(op: &HelperOp, outputs: &[String]) -> Result<()> {
    match op {
        HelperOp::MirrorInputSettings { .. } => {
            if outputs.len() != 2 {
                return Err(failure(
                    ErrorCode::HostCommandFailed,
                    format!(
                        "input mirror produced {} outputs, expected 2",
                        outputs.len()
                    ),
                ));
            }
        }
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
/// Filesystem seam for in-process helper executor tests and the real system implementation.
macro_rules! home_reset_fs_trait {
    ($vis:vis) => {
        $vis trait HomeResetFs: Send + Sync {
            fn ensure_private_dir(&self, path: &Path, owner_uid: u32) -> Result<()>;
            fn create_fresh_private_dir(&self, path: &Path, owner_uid: u32) -> Result<()>;
            fn rename_path(&self, src: &Path, dst: &Path) -> Result<()>;
            fn check_root_dir(&self, path: &Path) -> Result<()>;
            fn chown_tree_no_follow(&self, path: &Path, uid: u32, gid: u32) -> Result<()>;
            fn chmod_dir_no_follow(&self, path: &Path, mode: u32) -> Result<()>;
            fn remove_tree_no_follow(&self, path: &Path) -> Result<()>;
            fn remove_tree_if_exists_no_follow(&self, path: &Path) -> Result<()>;
            fn restore_quarantined_home(&self, home: &Path, quarantine_home: &Path) -> Result<()>;
            fn ensure_same_device(&self, home_parent: &Path, staging_root: &Path) -> Result<()>;
            fn prepare_golden_home(
                &self,
                home: &Path,
                uid: u32,
                gid: u32,
                mode: u32,
                profile_hash: &str,
            ) -> Result<()>;
            fn mirror_input_prefs(
                &self,
                home: &Path,
                uid: u32,
                gid: u32,
                host_uuid: &str,
                prefs: &[stage_core::helper::InputPref],
            ) -> Result<()>;
            fn verify_stage_file_nofollow(
                &self,
                home: &Path,
                rel_file: &Path,
                expected_uid: u32,
            ) -> Result<()>;
        }
    };
}

#[cfg(not(feature = "test-seams"))]
home_reset_fs_trait!(pub(crate));
#[cfg(feature = "test-seams")]
home_reset_fs_trait!(pub);

pub(crate) struct SystemHomeResetFs;

impl HomeResetFs for SystemHomeResetFs {
    fn ensure_private_dir(&self, path: &Path, owner_uid: u32) -> Result<()> {
        stage_platform::secure_fs::ensure_private_dir(path, owner_uid).map_err(stage_failure)
    }

    fn create_fresh_private_dir(&self, path: &Path, owner_uid: u32) -> Result<()> {
        stage_platform::secure_fs::create_fresh_private_dir(path, owner_uid).map_err(stage_failure)
    }

    fn rename_path(&self, src: &Path, dst: &Path) -> Result<()> {
        stage_platform::secure_fs::rename_path(src, dst).map_err(stage_failure)
    }

    fn check_root_dir(&self, path: &Path) -> Result<()> {
        stage_platform::secure_fs::verify_root_trusted_dir(path).map_err(stage_failure)
    }

    fn chown_tree_no_follow(&self, path: &Path, uid: u32, gid: u32) -> Result<()> {
        stage_platform::secure_fs::chown_tree_no_follow(path, uid, gid).map_err(stage_failure)
    }

    fn chmod_dir_no_follow(&self, path: &Path, mode: u32) -> Result<()> {
        stage_platform::secure_fs::chmod_dir_no_follow(path, mode).map_err(stage_failure)
    }

    fn remove_tree_no_follow(&self, path: &Path) -> Result<()> {
        stage_platform::secure_fs::remove_tree_no_follow(path).map_err(stage_failure)
    }

    fn remove_tree_if_exists_no_follow(&self, path: &Path) -> Result<()> {
        stage_platform::secure_fs::remove_tree_if_exists_no_follow(path).map_err(stage_failure)
    }

    fn restore_quarantined_home(&self, home: &Path, quarantine_home: &Path) -> Result<()> {
        stage_platform::secure_fs::restore_quarantined_home(home, quarantine_home)
            .map_err(stage_failure)
    }

    fn ensure_same_device(&self, home_parent: &Path, staging_root: &Path) -> Result<()> {
        stage_platform::secure_fs::verify_same_device(home_parent, staging_root)
            .map_err(stage_failure)
    }

    fn prepare_golden_home(
        &self,
        home: &Path,
        uid: u32,
        gid: u32,
        mode: u32,
        profile_hash: &str,
    ) -> Result<()> {
        stage_platform::secure_fs::prepare_golden_home(home, uid, gid, mode, profile_hash)
            .map_err(stage_failure)
    }

    fn mirror_input_prefs(
        &self,
        home: &Path,
        uid: u32,
        gid: u32,
        host_uuid: &str,
        prefs: &[stage_core::helper::InputPref],
    ) -> Result<()> {
        mirror_input_prefs_to_home(home, uid, gid, host_uuid, prefs)
    }

    fn verify_stage_file_nofollow(
        &self,
        home: &Path,
        rel_file: &Path,
        expected_uid: u32,
    ) -> Result<()> {
        stage_platform::secure_fs::verify_stage_file_nofollow(home, rel_file, expected_uid)
            .map_err(stage_failure)
    }
}

fn internal_flags(argv: &[String], names: &[&str]) -> Result<Vec<String>> {
    if argv.len() != 2 + names.len() * 2 {
        return Err(refusal(format!(
            "malformed internal helper action argv: {argv:?}"
        )));
    }
    let mut values = Vec::with_capacity(names.len());
    for (index, name) in names.iter().enumerate() {
        let flag_index = 2 + index * 2;
        if argv[flag_index] != *name {
            return Err(refusal(format!(
                "internal helper action {argv:?} missing expected flag {name}"
            )));
        }
        values.push(argv[flag_index + 1].clone());
    }
    Ok(values)
}

/// Refuse home reset while any process runs with the stage uid.
///
/// The helper has no path to the daemon's per-stage lifecycle lock; the engine holds its
/// StageLock across the reset call, so the helper verifies the observed process set instead.
fn verify_session_logged_out(host: &dyn HelperHost, uid: u32, account: &str) -> Result<()> {
    let text = run_text(host, &["/bin/ps", "-axo", "uid=,comm="])?;
    let processes = parse_ps_uid_comm(&text).map_err(|error| {
        failure(
            ErrorCode::HostCommandFailed,
            format!("parse ps output before home reset: {error}"),
        )
    })?;
    for (line_uid, comm) in processes {
        if line_uid == uid {
            return Err(failure(
                ErrorCode::SessionLogoutFailed,
                format!(
                    "stage uid {uid} still has process '{}'; refusing home reset for {account}",
                    comm.trim_end()
                ),
            ));
        }
    }
    Ok(())
}

fn execute_home_reset(
    host: &dyn HelperHost,
    op: &HelperOp,
    plan: &HelperPlan,
    state_dir: &Path,
    fs: &dyn HomeResetFs,
) -> Result<Vec<String>> {
    let expected = helper_actions_with_context(op, None, state_dir, None)?;
    if plan.details.commands != expected.commands {
        return Err(refusal(
            "home reset plan action list does not match the canonical validated plan",
        ));
    }
    let commands = &plan.details.commands;
    ensure_shell_free(commands)?;
    let mut outputs = Vec::new();
    for argv in commands {
        if argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM) {
            let verb = argv.get(1).map(String::as_str).unwrap_or("");
            match verb {
                "verify-same-device" => {
                    let flags = internal_flags(argv, &["--home-parent", "--staging-root"])?;
                    fs.ensure_same_device(Path::new(&flags[0]), Path::new(&flags[1]))?;
                    outputs.push(format!(
                        "verified {} and {} share a filesystem",
                        flags[0], flags[1]
                    ));
                }
                "verify-session-logged-out" => {
                    let flags = internal_flags(argv, &["--uid", "--account"])?;
                    let uid = flags[0]
                        .parse::<u32>()
                        .map_err(|_| refusal(format!("invalid uid in helper action: {argv:?}")))?;
                    verify_session_logged_out(host, uid, &flags[1])?;
                    outputs.push(format!("verified session logged out for uid {uid}"));
                }
                "ensure-private-dir" => {
                    let flags = internal_flags(argv, &["--path", "--owner-uid"])?;
                    let owner = flags[1].parse::<u32>().map_err(|_| {
                        refusal(format!("invalid owner uid in helper action: {argv:?}"))
                    })?;
                    fs.ensure_private_dir(Path::new(&flags[0]), owner)?;
                    outputs.push(format!("ensured private dir {}", flags[0]));
                }
                "create-fresh-private-dir" => {
                    let flags = internal_flags(argv, &["--path", "--owner-uid"])?;
                    let owner = flags[1].parse::<u32>().map_err(|_| {
                        refusal(format!("invalid owner uid in helper action: {argv:?}"))
                    })?;
                    fs.create_fresh_private_dir(Path::new(&flags[0]), owner)?;
                    outputs.push(format!("created fresh private dir {}", flags[0]));
                }
                "rename" => {
                    let flags = internal_flags(argv, &["--from", "--to"])?;
                    fs.rename_path(Path::new(&flags[0]), Path::new(&flags[1]))?;
                    outputs.push(format!("renamed {} to {}", flags[0], flags[1]));
                }
                "verify-root-trusted-dir" => {
                    let flags = internal_flags(argv, &["--path"])?;
                    fs.check_root_dir(Path::new(&flags[0]))?;
                    outputs.push(format!("verified root trusted dir {}", flags[0]));
                }
                "chown-tree-no-follow" => {
                    let flags = internal_flags(argv, &["--path", "--uid", "--group"])?;
                    let uid = flags[1]
                        .parse::<u32>()
                        .map_err(|_| refusal(format!("invalid uid in helper action: {argv:?}")))?;
                    let gid = stage_platform::unix::group_gid(&flags[2]).map_err(stage_failure)?;
                    fs.chown_tree_no_follow(Path::new(&flags[0]), uid, gid)?;
                    outputs.push(format!(
                        "changed ownership without following symlinks on {} to {uid}:{gid}",
                        flags[0]
                    ));
                }
                "chmod-dir-no-follow" => {
                    let flags = internal_flags(argv, &["--path", "--mode"])?;
                    let mode = u32::from_str_radix(&flags[1], 8).map_err(|_| {
                        refusal(format!("invalid octal mode in helper action: {argv:?}"))
                    })?;
                    fs.chmod_dir_no_follow(Path::new(&flags[0]), mode)?;
                    outputs.push(format!("changed directory mode on {}", flags[0]));
                }
                "remove-tree-no-follow" => {
                    let flags = internal_flags(argv, &["--path"])?;
                    fs.remove_tree_no_follow(Path::new(&flags[0]))?;
                    outputs.push(format!("removed quarantined tree {}", flags[0]));
                }
                "remove-tree-if-exists-no-follow" => {
                    let flags = internal_flags(argv, &["--path"])?;
                    fs.remove_tree_if_exists_no_follow(Path::new(&flags[0]))?;
                    outputs.push(format!("cleared stale tree {}", flags[0]));
                }
                "restore-quarantined-home" => {
                    let flags = internal_flags(argv, &["--home", "--quarantine-home"])?;
                    fs.restore_quarantined_home(Path::new(&flags[0]), Path::new(&flags[1]))?;
                    outputs.push(format!(
                        "recovered quarantined home {} to {}",
                        flags[1], flags[0]
                    ));
                }
                other => {
                    return Err(refusal(format!(
                        "unknown internal helper action verb '{other}'"
                    )))
                }
            }
        } else if argv.first().map(String::as_str) == Some("/usr/bin/ditto") {
            let output = host.run(argv, 30_000)?;
            if !output.success {
                return Err(failure(
                    ErrorCode::HostCommandFailed,
                    format!("command failed: {}", argv.join(" ")),
                ));
            }
            outputs.push(output.stdout);
        } else {
            return Err(refusal(format!(
                "unexpected command in home reset action list: {argv:?}"
            )));
        }
    }
    Ok(outputs)
}

fn execute_seed_golden_home(
    host: &dyn HelperHost,
    op: &HelperOp,
    plan: &HelperPlan,
    state_dir: &Path,
    fs: &dyn HomeResetFs,
) -> Result<Vec<String>> {
    let expected = helper_actions_with_context(op, None, state_dir, None)?;
    if plan.details.commands != expected.commands {
        return Err(refusal(
            "seed golden home plan action list does not match the canonical validated plan",
        ));
    }
    let commands = &plan.details.commands;
    ensure_shell_free(commands)?;
    let mut outputs = Vec::new();
    for argv in commands {
        if argv.first().map(String::as_str) == Some(HELPER_INTERNAL_PROGRAM) {
            let verb = argv.get(1).map(String::as_str).unwrap_or("");
            match verb {
                "prepare-golden-home" => {
                    let flags = internal_flags(
                        argv,
                        &["--path", "--uid", "--group", "--mode", "--profile-hash"],
                    )?;
                    let uid = flags[1]
                        .parse::<u32>()
                        .map_err(|_| refusal(format!("invalid uid in helper action: {argv:?}")))?;
                    let gid = stage_platform::unix::group_gid(&flags[2]).map_err(stage_failure)?;
                    let mode = u32::from_str_radix(&flags[3], 8).map_err(|_| {
                        refusal(format!("invalid octal mode in helper action: {argv:?}"))
                    })?;
                    fs.prepare_golden_home(Path::new(&flags[0]), uid, gid, mode, &flags[4])?;
                    outputs.push(format!("prepared golden home {}", flags[0]));
                }
                other => {
                    return Err(refusal(format!(
                        "unknown internal helper action verb '{other}'"
                    )))
                }
            }
        } else {
            let output = host.run(argv, 30_000)?;
            if !output.success {
                return Err(failure(
                    ErrorCode::HostCommandFailed,
                    format!("command failed: {}", argv.join(" ")),
                ));
            }
            outputs.push(output.stdout);
        }
    }
    Ok(outputs)
}

/// Per-account helper lifecycle lock under the root-private helper state dir. Taken
/// non-blocking: a second caller (for example one talking to the socket directly, bypassing the
/// engine's `StageLock`) is refused with a retryable error instead of waiting.
fn lock_account_lifecycle(
    state_dir: &Path,
    op: &HelperOp,
) -> Result<Option<stage_platform::store::LockGuard>> {
    if !matches!(
        op,
        HelperOp::CreateStageAccount { .. }
            | HelperOp::RemoveStageAccount { .. }
            | HelperOp::SeedGoldenHome { .. }
            | HelperOp::ResetHomeFromGolden { .. }
            | HelperOp::MirrorInputSettings { .. }
    ) {
        return Ok(None);
    }
    let uid = helper_op_uid(op);
    let path = state_dir.join(format!("helper-account-{uid}.lock"));
    match stage_platform::store::try_lock_exclusive(&path).map_err(stage_failure)? {
        Some(guard) => Ok(Some(guard)),
        None => Err(failure(
            ErrorCode::DaemonBusy,
            format!("another helper operation is changing stage uid {uid}; retry once it finishes"),
        )),
    }
}

fn execute_channel_op_inner(
    host: &dyn HelperHost,
    op: &HelperOp,
    plan: &HelperPlan,
    state_dir: &Path,
    now_unix: u64,
    fs: &dyn HomeResetFs,
) -> Result<(Vec<String>, String)> {
    let _account_lock = lock_account_lifecycle(state_dir, op)?;
    execute_channel_op_locked(host, op, plan, state_dir, now_unix, fs)
}

fn execute_mirror_input(
    host: &dyn HelperHost,
    op: &HelperOp,
    plan: &HelperPlan,
    state_dir: &Path,
    fs: &dyn HomeResetFs,
) -> Result<Vec<String>> {
    let expected = helper_actions_with_context(op, None, state_dir, None)?;
    if plan.details.commands != expected.commands {
        return Err(refusal(
            "input mirror plan action list does not match the canonical validated plan",
        ));
    }
    let HelperOp::MirrorInputSettings {
        account,
        uid,
        host_uuid,
        prefs,
    } = op
    else {
        return Err(refusal("expected MirrorInputSettings operation"));
    };
    let gid = stage_platform::unix::group_gid("staff").map_err(stage_failure)?;
    verify_session_logged_out(host, *uid, account)?;
    let home = stage_core::helper::stage_account_home(account);
    fs.mirror_input_prefs(&home, *uid, gid, host_uuid, prefs)?;
    Ok(vec![
        format!("verified session logged out for uid {uid}"),
        format!(
            "mirrored {} console input preference(s) into {account} (uid {uid})",
            prefs.len()
        ),
    ])
}

/// The executor body; the caller already holds the account lifecycle lock for `op`.
fn execute_channel_op_locked(
    host: &dyn HelperHost,
    op: &HelperOp,
    plan: &HelperPlan,
    state_dir: &Path,
    now_unix: u64,
    fs: &dyn HomeResetFs,
) -> Result<(Vec<String>, String)> {
    if matches!(
        op,
        HelperOp::SnapshotBaseline { .. }
            | HelperOp::RestoreBaseline { .. }
            | HelperOp::VerifyBaseline { .. }
    ) {
        return execute_baseline_op(host, op, plan, state_dir, now_unix);
    }
    if matches!(op, HelperOp::ResetHomeFromGolden { .. }) {
        let outputs = execute_home_reset(host, op, plan, state_dir, fs)?;
        return Ok((outputs, plan.summary.clone()));
    }
    if matches!(op, HelperOp::SeedGoldenHome { .. }) {
        let outputs = execute_seed_golden_home(host, op, plan, state_dir, fs)?;
        validate_execution(op, &outputs)?;
        return Ok((outputs, plan.summary.clone()));
    }
    if matches!(op, HelperOp::MirrorInputSettings { .. }) {
        let outputs = execute_mirror_input(host, op, plan, state_dir, fs)?;
        validate_execution(op, &outputs)?;
        return Ok((outputs, plan.summary.clone()));
    }
    let expected = helper_actions_with_context(op, None, state_dir, None)?;
    if plan.details.commands != expected.commands {
        return Err(refusal(
            "helper plan action list does not match the canonical validated plan",
        ));
    }
    if let HelperOp::SeedTccApproval { account, uid, .. } = op {
        fs.verify_stage_file_nofollow(
            &stage_core::helper::stage_account_home(account),
            Path::new("Library/Application Support/com.apple.TCC/TCC.db"),
            *uid,
        )?;
    }
    let commands = &plan.details.commands;
    ensure_shell_free(commands)?;
    let outputs = execute_commands(host, commands, RunAsUidPolicy::for_op(op))?;
    validate_execution(op, &outputs)?;
    Ok((outputs, plan.summary.clone()))
}

pub fn execute_channel_op(
    host: &dyn HelperHost,
    op: &HelperOp,
    plan: &HelperPlan,
    state_dir: &Path,
    now_unix: u64,
) -> Result<(Vec<String>, String)> {
    execute_channel_op_inner(host, op, plan, state_dir, now_unix, &SystemHomeResetFs)
}

/// Executor entry point with an injected filesystem dependency; the same action loop, ordering
/// and validation run as production.
#[cfg(feature = "test-seams")]
pub fn execute_channel_op_with_fs(
    host: &dyn HelperHost,
    op: &HelperOp,
    plan: &HelperPlan,
    state_dir: &Path,
    now_unix: u64,
    fs: &dyn HomeResetFs,
) -> Result<(Vec<String>, String)> {
    execute_channel_op_inner(host, op, plan, state_dir, now_unix, fs)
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

fn preview_for_channel(
    op: &HelperOp,
    config: &HelperConfig,
    host: &dyn HelperHost,
    now_unix: u64,
) -> std::result::Result<(HelperPlan, ConsoleIdentity), Box<HelperChannelResponse>> {
    let console = host
        .console()
        .map_err(|error| Box::new(failure_from_error(error)))?;
    let baseline = match op {
        HelperOp::RestoreBaseline { uid, .. } => Some(
            read_baseline_snapshot(state_dir_for(config), *uid)
                .map_err(|error| Box::new(failure_from_error(error)))?,
        ),
        _ => None,
    };
    let observed_disabled = match op {
        HelperOp::RestoreBaseline { uid, .. } => {
            let argv = vec![
                String::from("/bin/launchctl"),
                String::from("print-disabled"),
                format!("gui/{uid}"),
            ];
            let output = host
                .run(&argv, 5_000)
                .map_err(|error| Box::new(failure_from_error(error)))?;
            if !output.success {
                return Err(Box::new(failure_from_error(failure(
                    ErrorCode::HostCommandFailed,
                    format!(
                        "observe current disabled labels for uid {uid} failed (exit {:?})",
                        output.exit_code
                    ),
                ))));
            }
            Some(
                parse_launchctl_disabled_text(&output.stdout)
                    .map_err(|error| Box::new(failure_from_error(error)))?,
            )
        }
        _ => None,
    };
    let plan = preview_helper_op_with_context(
        op.clone(),
        now_unix,
        Some(&console),
        baseline.as_ref(),
        state_dir_for(config),
        observed_disabled.as_deref(),
    )
    .map_err(|error| Box::new(core_error_response(error)))?;
    preflight_stage_target(op, config, host, &console)
        .map_err(|error| Box::new(failure_from_error(error)))?;
    Ok((plan, console))
}

/// Consume exactly one unused, unexpired approval record bound to the operation + normalized
/// arguments + concrete action list + current helper policy digest. Persisted as used before
/// any side effect.
pub fn consume_matching_approval(
    store: &mut HelperApprovalStore,
    op: &HelperOp,
    details: &stage_core::helper::HelperPlanDetails,
    now_unix: u64,
) -> std::result::Result<(), (ErrorCode, String)> {
    let digest = helper_approval_digest(op, details).map_err(|error| {
        (
            ErrorCode::HarnessInternalError,
            format!("compute helper approval digest: {error}"),
        )
    })?;
    let policy = helper_policy_digest();
    let unused_matching = |record: &HelperApprovalRecord| {
        record.op_digest == digest
            && record.policy_digest == policy
            && record.used_at_unix.is_none()
    };
    let Some(index) = store
        .records
        .iter()
        .position(|record| unused_matching(record) && now_unix < record.expires_at_unix)
    else {
        if store.records.iter().any(unused_matching) {
            return Err((
                ErrorCode::PolicyApprovalExpired,
                format!("approval bound to digest {digest} is expired"),
            ));
        }
        return Err((
            ErrorCode::PolicyApprovalRequired,
            format!(
                "no unused approval is bound to digest {digest}; an owner must run `sudo stage-install approve {digest}`"
            ),
        ));
    };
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
                Err(response) => return *response,
            };
            let mut approval_digest = None;
            let mut approval_request = None;
            if helper_requires_approval(&op) {
                let request = match HelperApprovalRequest::from_plan(&op, &plan, now) {
                    Ok(request) => request,
                    Err(error) => return failure_from_error(error.into()),
                };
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
                Err(response) => return *response,
            };
            let euid = match host.euid() {
                Ok(euid) => euid,
                Err(error) => return failure_from_error(error),
            };
            if helper_is_mutating(&op) && euid != 0 {
                return HelperChannelResponse::failure(
                    ErrorCode::PolicyHelperOpUnapproved,
                    "mutating helper operations must run as root",
                );
            }
            let binding_digest = match helper_op_binding_digest(&op) {
                Ok(digest) => digest,
                Err(error) => return failure_from_error(error.into()),
            };
            // Take the account lock first: a busy account must refuse before it can burn the
            // single-use approval, and the lock then covers consume + execute.
            let _account_lock = match lock_account_lifecycle(state_dir_for(config), &op) {
                Ok(lock) => lock,
                Err(error) => return failure_from_error(error),
            };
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
                if let Err((code, message)) =
                    consume_matching_approval(&mut store, &op, &plan.details, now)
                {
                    return HelperChannelResponse::failure(code, message);
                }
                if let Err(error) = write_approval_store(&path, &store) {
                    return failure_from_error(error);
                }
                drop(_lock);
            }
            let (outputs, detail) = match execute_channel_op_locked(
                host,
                &op,
                &plan,
                state_dir_for(config),
                now,
                &SystemHomeResetFs,
            ) {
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
    let euid = host.euid()?;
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
                    &HelperChannelResponse::failure(error.code, error.message.clone()),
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
        "approval_digest": if helper_requires_approval(&plan.op) {
            Some(helper_approval_digest(&plan.op, &plan.details)?)
        } else {
            None
        },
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

#[cfg(test)]
mod input_mirror_tests {
    use super::*;
    use stage_core::helper::{InputPref, InputTarget, InputValue};

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_owned()).collect()
    }

    #[test]
    fn run_as_uid_allows_only_seed_tcc_sqlite3_as_staff_and_expected_uid() {
        let tcc = RunAsUidPolicy::SeedTcc { uid: 502 };
        let sqlite = argv(&["/usr/bin/sqlite3", "db", "sql"]);
        let defaults = argv(&["/usr/bin/defaults", "write", "x", "k", "-bool", "true"]);
        let mkdir = argv(&["/bin/mkdir", "-p", "x"]);
        assert!(tcc.allows(502, "staff", &sqlite));
        assert!(!tcc.allows(503, "staff", &sqlite));
        assert!(!tcc.allows(502, "wheel", &sqlite));
        assert!(!tcc.allows(502, "staff", &defaults));
        assert!(!tcc.allows(502, "staff", &mkdir));
        assert!(!RunAsUidPolicy::None.allows(502, "staff", &sqlite));
    }

    #[test]
    fn mirror_input_prefs_replaces_domains_merges_globals_and_refuses_symlinks() {
        use std::os::unix::fs::symlink;

        let root = stage_test_support::short_temp_root().expect("temp root");
        let home = root.path();
        let uid = stage_platform::unix::current_uid().expect("uid");
        let gid = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(home).expect("home meta").gid()
        };
        let uuid = "11111111-2222-3333-4444-555555555555";
        let prefs_dir = home.join("Library/Preferences");
        let by_host_dir = prefs_dir.join("ByHost");
        let prefs_fd = stage_platform::secure_fs::open_owned_dir_nofollow(
            home,
            &["Library", "Preferences"],
            uid,
            gid,
            0o700,
        )
        .expect("prefs dir");
        let _by_host_fd = stage_platform::secure_fs::open_owned_dir_nofollow(
            home,
            &["Library", "Preferences", "ByHost"],
            uid,
            gid,
            0o700,
        )
        .expect("byhost dir");

        // Pre-populate stale key in domain plist and unrelated key in global + by-host plists.
        let mut stale_domain = plist::Dictionary::new();
        stale_domain.insert(String::from("StaleKey"), plist::Value::Boolean(true));
        stage_platform::secure_fs::write_atomic_regular_file_at_nofollow(
            &prefs_fd,
            "com.apple.AppleMultitouchTrackpad.plist",
            &encode_plist_dict(&stale_domain).expect("encode"),
            uid,
            gid,
            0o600,
        )
        .expect("write");

        let mut existing_global = plist::Dictionary::new();
        existing_global.insert(
            String::from("AppleLanguages"),
            plist::Value::Array(vec![plist::Value::String(String::from("en"))]),
        );
        stage_platform::secure_fs::write_atomic_regular_file_at_nofollow(
            &prefs_fd,
            ".GlobalPreferences.plist",
            &encode_plist_dict(&existing_global).expect("encode"),
            uid,
            gid,
            0o600,
        )
        .expect("write");

        let prefs = vec![
            InputPref {
                target: InputTarget::Domain(String::from("com.apple.AppleMultitouchTrackpad")),
                key: String::from("Clicking"),
                value: InputValue::Bool(true),
            },
            InputPref {
                target: InputTarget::Global,
                key: String::from("KeyRepeat"),
                value: InputValue::Int(-2),
            },
            InputPref {
                target: InputTarget::GlobalByHost,
                key: String::from("com.apple.trackpad.scaling"),
                value: InputValue::Real(String::from("0.1234567890123456")),
            },
        ];
        mirror_input_prefs_to_home(home, uid, gid, uuid, &prefs).expect("mirror");

        // Domain plist replaced stale key.
        let domain_bytes =
            std::fs::read(prefs_dir.join("com.apple.AppleMultitouchTrackpad.plist")).expect("read");
        let domain_dict = decode_plist_dict(&domain_bytes, "domain").expect("decode");
        assert!(!domain_dict.contains_key("StaleKey"));
        assert_eq!(
            domain_dict.get("Clicking"),
            Some(&plist::Value::Boolean(true))
        );

        // Global plist preserved unrelated key and wrote negative int.
        let global_bytes = std::fs::read(prefs_dir.join(".GlobalPreferences.plist")).expect("read");
        let global_dict = decode_plist_dict(&global_bytes, "global").expect("decode");
        assert!(global_dict.contains_key("AppleLanguages"));
        assert_eq!(
            global_dict
                .get("KeyRepeat")
                .and_then(plist::Value::as_signed_integer),
            Some(-2)
        );

        // ByHost plist preserved exact f64 precision.
        let bh_bytes = std::fs::read(by_host_dir.join(format!(".GlobalPreferences.{uuid}.plist")))
            .expect("read");
        let bh_dict = decode_plist_dict(&bh_bytes, "byhost").expect("decode");
        assert_eq!(
            bh_dict
                .get("com.apple.trackpad.scaling")
                .and_then(plist::Value::as_real),
            Some(0.1234567890123456)
        );

        // Symlink in GlobalPreferences is refused and target untouched.
        let decoy = root.path().join("decoy.plist");
        stage_platform::store::write_atomic_user_with_mode(&decoy, b"untouched", 0o600)
            .expect("decoy");
        let global_path = prefs_dir.join(".GlobalPreferences.plist");
        stage_platform::store::remove_file_if_exists(&global_path).expect("rm");
        symlink(&decoy, &global_path).expect("symlink");
        assert!(mirror_input_prefs_to_home(home, uid, gid, uuid, &prefs).is_err());
        assert_eq!(std::fs::read(&decoy).expect("decoy"), b"untouched");

        // Wrong owner uid is refused.
        assert!(
            mirror_input_prefs_to_home(home, uid.saturating_add(1), gid, uuid, &prefs).is_err()
        );
    }

    fn encode_binary_plist(dict: &plist::Dictionary) -> Vec<u8> {
        let mut bytes = Vec::new();
        plist::Value::Dictionary(dict.clone())
            .to_writer_binary(&mut bytes)
            .expect("encode binary plist");
        assert!(bytes.starts_with(b"bplist00"));
        bytes
    }

    #[test]
    fn mirror_input_prefs_merges_existing_binary_plists() {
        let root = stage_test_support::short_temp_root().expect("temp root");
        let home = root.path();
        let uid = stage_platform::unix::current_uid().expect("uid");
        let gid = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(home).expect("home meta").gid()
        };
        let uuid = "11111111-2222-3333-4444-555555555555";
        let prefs_fd = stage_platform::secure_fs::open_owned_dir_nofollow(
            home,
            &["Library", "Preferences"],
            uid,
            gid,
            0o700,
        )
        .expect("prefs dir");
        let by_host_fd = stage_platform::secure_fs::open_owned_dir_nofollow(
            home,
            &["Library", "Preferences", "ByHost"],
            uid,
            gid,
            0o700,
        )
        .expect("byhost dir");

        let mut existing_global = plist::Dictionary::new();
        existing_global.insert(
            String::from("AppleLocale"),
            plist::Value::String(String::from("en_US")),
        );
        stage_platform::secure_fs::write_atomic_regular_file_at_nofollow(
            &prefs_fd,
            ".GlobalPreferences.plist",
            &encode_binary_plist(&existing_global),
            uid,
            gid,
            0o600,
        )
        .expect("write global bplist");

        let mut existing_byhost = plist::Dictionary::new();
        existing_byhost.insert(String::from("PreserveMe"), plist::Value::Integer(42.into()));
        let bh_name = format!(".GlobalPreferences.{uuid}.plist");
        stage_platform::secure_fs::write_atomic_regular_file_at_nofollow(
            &by_host_fd,
            &bh_name,
            &encode_binary_plist(&existing_byhost),
            uid,
            gid,
            0o600,
        )
        .expect("write byhost bplist");

        let prefs = vec![
            InputPref {
                target: InputTarget::Global,
                key: String::from("KeyRepeat"),
                value: InputValue::Int(2),
            },
            InputPref {
                target: InputTarget::GlobalByHost,
                key: String::from("com.apple.mouse.tapBehavior"),
                value: InputValue::Bool(true),
            },
        ];
        mirror_input_prefs_to_home(home, uid, gid, uuid, &prefs).expect("merge binary plists");

        let global_bytes =
            std::fs::read(home.join("Library/Preferences/.GlobalPreferences.plist")).expect("read");
        let global_dict = decode_plist_dict(&global_bytes, "global").expect("decode");
        assert_eq!(
            global_dict
                .get("AppleLocale")
                .and_then(plist::Value::as_string),
            Some("en_US")
        );
        assert_eq!(
            global_dict
                .get("KeyRepeat")
                .and_then(plist::Value::as_signed_integer),
            Some(2)
        );

        let bh_bytes = std::fs::read(home.join("Library/Preferences/ByHost").join(&bh_name))
            .expect("read byhost");
        let bh_dict = decode_plist_dict(&bh_bytes, "byhost").expect("decode byhost");
        assert_eq!(
            bh_dict
                .get("PreserveMe")
                .and_then(plist::Value::as_signed_integer),
            Some(42)
        );
        assert_eq!(
            bh_dict
                .get("com.apple.mouse.tapBehavior")
                .and_then(plist::Value::as_boolean),
            Some(true)
        );
    }

    #[test]
    fn mirror_input_prefs_refuses_fifo_without_blocking() {
        let root = stage_test_support::short_temp_root().expect("temp root");
        let home = root.path();
        let uid = stage_platform::unix::current_uid().expect("uid");
        let gid = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::symlink_metadata(home).expect("home meta").gid()
        };
        let uuid = "11111111-2222-3333-4444-555555555555";
        let _prefs_fd = stage_platform::secure_fs::open_owned_dir_nofollow(
            home,
            &["Library", "Preferences"],
            uid,
            gid,
            0o700,
        )
        .expect("prefs dir");
        let fifo = home.join("Library/Preferences/.GlobalPreferences.plist");
        let status = std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(status.success());

        let prefs = vec![InputPref {
            target: InputTarget::Global,
            key: String::from("KeyRepeat"),
            value: InputValue::Int(2),
        }];
        let result = mirror_input_prefs_to_home(home, uid, gid, uuid, &prefs);
        assert!(result.is_err(), "FIFO must fail closed immediately");
    }
}
