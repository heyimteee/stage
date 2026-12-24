use crate::process::ProcessRunner;
use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::helper::ConsoleIdentity;

fn console_error(reason: &str, message: impl Into<String>) -> StageError {
    let mut error = StageError::new(
        ErrorCode::PolicyConsoleUserTarget,
        Phase::Preflight,
        message,
    );
    error.details = serde_json::json!({"reason": reason});
    error
}

fn run_text(runner: &dyn ProcessRunner, argv: &[&str]) -> Result<String, StageError> {
    let owned: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
    let output = runner.run(&owned, 5_000).map_err(|error| {
        console_error(
            "console_identity_unobserved",
            format!(
                "read-only observation '{}' failed: {}",
                argv.join(" "),
                error.message
            ),
        )
    })?;
    if !output.success {
        return Err(console_error(
            "console_identity_unobserved",
            format!("read-only observation '{}' failed", argv.join(" ")),
        ));
    }
    let trimmed = output.stdout.trim();
    if trimmed.is_empty() {
        return Err(console_error(
            "console_identity_unobserved",
            format!(
                "read-only observation '{}' returned empty output",
                argv.join(" ")
            ),
        ));
    }
    Ok(trimmed.to_owned())
}

pub fn parse_id_groups(output: &str) -> Result<Vec<String>, StageError> {
    let groups: Vec<String> = output
        .split_whitespace()
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect();
    if groups.is_empty() {
        return Err(StageError::new(
            ErrorCode::HostCommandFailed,
            Phase::Preflight,
            "parse id -Gn output: empty group list",
        ));
    }
    for group in &groups {
        if !group
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '$' | '+' | '@'))
        {
            return Err(StageError::new(
                ErrorCode::HostCommandFailed,
                Phase::Preflight,
                format!("parse id -Gn output: invalid group token '{group}'"),
            ));
        }
    }
    Ok(groups)
}

pub fn console_uid_probe_argv() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        vec![
            String::from("/usr/bin/stat"),
            String::from("-f"),
            String::from("%u"),
            String::from("/dev/console"),
        ]
    }
    #[cfg(not(target_os = "macos"))]
    {
        vec![
            String::from("/usr/bin/stat"),
            String::from("-c"),
            String::from("%u"),
            String::from("/dev/console"),
        ]
    }
}

/// Derive the console identity exclusively from read-only observation: owner uid of `/dev/console`
/// plus directory-service lookup in both directions. Never accepts caller-supplied overrides and
/// refuses when either observation is unavailable or inconsistent.
pub fn probe_console_identity(runner: &dyn ProcessRunner) -> Result<ConsoleIdentity, StageError> {
    let uid_argv = console_uid_probe_argv();
    let uid_refs: Vec<&str> = uid_argv.iter().map(String::as_str).collect();
    let uid_text = run_text(runner, &uid_refs)?;
    let uid = uid_text.parse::<u32>().map_err(|_| {
        console_error(
            "console_identity_unobserved",
            format!("console uid observation returned non-numeric value '{uid_text}'"),
        )
    })?;
    let account = run_text(runner, &["/usr/bin/id", "-un", &uid.to_string()])?;
    if account.is_empty()
        || account.contains('\n')
        || account.contains(':')
        || account.starts_with('-')
    {
        return Err(console_error(
            "console_identity_unobserved",
            "directory-service lookup returned an invalid console account name",
        ));
    }
    let resolved = run_text(runner, &["/usr/bin/id", "-u", &account])?;
    if resolved.parse::<u32>().ok() != Some(uid) {
        return Err(console_error(
            "console_identity_inconsistent",
            format!(
                "console account '{account}' uid lookup '{resolved}' does not match /dev/console owner {uid}"
            ),
        ));
    }
    Ok(ConsoleIdentity { account, uid })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageAccountObservation {
    pub account: String,
    pub uid: u32,
    pub admin: bool,
}

/// Read-only directory-service observation of the requested stage account. Verifies uid >= 502,
/// account/uid round-trip, non-admin membership, and distinctness from the observed console user.
pub fn observe_stage_account(
    runner: &dyn ProcessRunner,
    account: &str,
    uid: u32,
    console: Option<&ConsoleIdentity>,
) -> Result<StageAccountObservation, StageError> {
    if uid < 502 {
        return Err(StageError::new(
            ErrorCode::PolicyConsoleUserTarget,
            Phase::Preflight,
            format!("stage uid {uid} is below 502"),
        ));
    }
    let Some(console) = console else {
        return Err(console_error(
            "console_identity_unobserved",
            "refusing stage account operation without an observed console identity",
        ));
    };
    if account == console.account || uid == console.uid {
        return Err(console_error(
            "console_account",
            format!("requested stage account '{account}' (uid {uid}) matches the console user"),
        ));
    }
    let observed_uid = run_text(runner, &["/usr/bin/id", "-u", account]).map_err(|_| {
        StageError::new(
            ErrorCode::SessionAccountLocked,
            Phase::Preflight,
            format!("stage account '{account}' is not present"),
        )
    })?;
    let observed_uid = observed_uid.parse::<u32>().map_err(|_| {
        StageError::new(
            ErrorCode::SessionAccountLocked,
            Phase::Preflight,
            format!("stage account '{account}' uid observation is invalid"),
        )
    })?;
    if observed_uid != uid {
        return Err(StageError::new(
            ErrorCode::SessionAccountLocked,
            Phase::Preflight,
            format!(
                "stage account '{account}' observed uid {observed_uid} does not match configured {uid}"
            ),
        ));
    }
    let resolved_account = run_text(runner, &["/usr/bin/id", "-un", &uid.to_string()])?;
    if resolved_account != account {
        return Err(StageError::new(
            ErrorCode::SessionAccountLocked,
            Phase::Preflight,
            format!(
                "uid {uid} resolves to '{resolved_account}', not configured stage account '{account}'"
            ),
        ));
    }
    let groups = run_text(runner, &["/usr/bin/id", "-Gn", account])?;
    let groups = parse_id_groups(&groups)?;
    let admin = groups.iter().any(|group| group == "admin");
    if admin {
        return Err(StageError::new(
            ErrorCode::PolicyHelperOpUnapproved,
            Phase::Preflight,
            format!("stage account '{account}' must not be a member of the admin group"),
        ));
    }
    Ok(StageAccountObservation {
        account: account.to_owned(),
        uid,
        admin,
    })
}
