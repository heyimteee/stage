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

/// Read-only observation of the GUI sessions. `/dev/console` is NOT the source: it is owned by the
/// most recent GUI login (fast user switching), not by the session on screen.
pub fn console_sessions_probe_argv() -> Vec<String> {
    vec![
        String::from("/usr/sbin/ioreg"),
        String::from("-n"),
        String::from("Root"),
        String::from("-d1"),
        String::from("-a"),
    ]
}

fn unobserved(message: impl Into<String>) -> StageError {
    console_error("console_identity_unobserved", message)
}

/// Parse `ioreg -a` output and return the single session with `kCGSSessionOnConsoleKey == true`.
/// Zero on-console sessions (login window), more than one, or any malformed/missing key is an
/// error: the console identity is never guessed.
pub fn parse_on_console_session(xml: &str) -> Result<(String, u32), StageError> {
    let value =
        plist::Value::from_reader_xml(std::io::Cursor::new(xml.as_bytes())).map_err(|error| {
            unobserved(format!(
                "ioreg output is not a valid property list: {error}"
            ))
        })?;
    let roots: Vec<&plist::Dictionary> = match &value {
        plist::Value::Array(items) => items
            .iter()
            .filter_map(plist::Value::as_dictionary)
            .collect(),
        plist::Value::Dictionary(dict) => vec![dict],
        _ => Vec::new(),
    };
    let mut holders = roots
        .iter()
        .filter(|dict| dict.contains_key("IOConsoleUsers"));
    let (Some(holder), None) = (holders.next(), holders.next()) else {
        return Err(unobserved(
            "ioreg output has no single IOConsoleUsers entry; the console session is unobserved",
        ));
    };
    let sessions = holder
        .get("IOConsoleUsers")
        .and_then(plist::Value::as_array)
        .ok_or_else(|| unobserved("IOConsoleUsers is not an array"))?;
    let mut on_console: Vec<(String, u32)> = Vec::new();
    for session in sessions {
        let dict = session
            .as_dictionary()
            .ok_or_else(|| unobserved("IOConsoleUsers entry is not a dictionary"))?;
        let on = dict
            .get("kCGSSessionOnConsoleKey")
            .and_then(plist::Value::as_boolean)
            .ok_or_else(|| unobserved("session lacks a boolean kCGSSessionOnConsoleKey"))?;
        if !on {
            continue;
        }
        let name = dict
            .get("kCGSSessionUserNameKey")
            .and_then(plist::Value::as_string)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| unobserved("on-console session lacks kCGSSessionUserNameKey"))?;
        let uid = dict
            .get("kCGSSessionUserIDKey")
            .and_then(plist::Value::as_unsigned_integer)
            .and_then(|uid| u32::try_from(uid).ok())
            .ok_or_else(|| unobserved("on-console session lacks a valid kCGSSessionUserIDKey"))?;
        on_console.push((name.to_owned(), uid));
    }
    match on_console.len() {
        1 => Ok(on_console.remove(0)),
        0 => Err(unobserved(
            "no on-console session (login window); console identity is unobserved",
        )),
        count => Err(unobserved(format!(
            "{count} sessions claim the console; console identity is unobserved"
        ))),
    }
}

/// Derive the console identity exclusively from read-only observation: the single
/// `IOConsoleUsers` session with `kCGSSessionOnConsoleKey == true`, cross-checked name<->uid
/// through the directory service. Never accepts caller-supplied overrides and refuses when an
/// observation is unavailable, ambiguous or inconsistent.
pub fn probe_console_identity(runner: &dyn ProcessRunner) -> Result<ConsoleIdentity, StageError> {
    let argv = console_sessions_probe_argv();
    let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
    let text = run_text(runner, &refs)?;
    let (account, uid) = parse_on_console_session(&text)?;
    if account.contains('\n') || account.contains(':') || account.starts_with('-') {
        return Err(console_error(
            "console_identity_unobserved",
            "on-console session has an invalid account name",
        ));
    }
    let by_uid = run_text(runner, &["/usr/bin/id", "-un", &uid.to_string()])?;
    let by_name = run_text(runner, &["/usr/bin/id", "-u", &account])?;
    if by_uid != account || by_name.parse::<u32>().ok() != Some(uid) {
        return Err(console_error(
            "console_identity_inconsistent",
            format!(
                "on-console session '{account}' (uid {uid}) does not match directory service (name for uid '{by_uid}', uid for name '{by_name}')"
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
