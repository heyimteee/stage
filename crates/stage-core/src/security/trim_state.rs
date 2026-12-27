//! Read-only assessment of the root-owned trim state directory (`<helper state>/trim/`,
//! bare-security contract §0.21, §0.22, §7.1). Legacy baseline/seed/reset/remove helper ops and
//! the `install-helper`/`uninstall-helper` installer verbs refuse while any trim transaction is
//! pending. Anything this module cannot read or recognise counts as pending: an unreadable,
//! unknown or corrupt entry never becomes "no transaction".

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::{ErrorCode, Phase, StageError};

/// Directory name of the trim state below the helper state directory.
pub const TRIM_DIR_NAME: &str = "trim";

/// Schema version of the root-owned provisioning record (`trim/provisioning-<uid>.json`).
pub const PROVISIONING_SCHEMA_VERSION: u32 = 1;

pub fn trim_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(TRIM_DIR_NAME)
}

/// Root-owned provisioning binding path (`<helper state>/trim/provisioning-<uid>.json`, §0.19).
pub fn provisioning_path(state_dir: &Path, uid: u32) -> PathBuf {
    trim_dir(state_dir).join(format!("provisioning-{uid}.json"))
}

/// Root-owned record armed by `create-account` (`seeded: false`), atomically consumed by the
/// first `seed-golden-home` (`seeded: true`), and deleted by `remove-account` after the account
/// is verified absent (bare-security contract §0.19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningRecord {
    pub schema_version: u32,
    pub uid: u32,
    pub created_at: u64,
    pub seeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub twin_entries_sha256: Option<String>,
}

/// Canonical SHA-256 of the sorted deduplicated interim Twin seed labels.
pub fn interim_twin_entries_sha256(labels: &[String]) -> String {
    let mut sorted = labels.to_vec();
    sorted.sort();
    sorted.dedup();
    crate::evidence_v2::sha256_hex(sorted.join("\n").as_bytes())
}

/// Validate metadata of the root-owned `trim/` directory before trusting a provisioning record.
pub fn validate_trim_dir_metadata(
    dir_uid: u32,
    mode: u32,
    is_dir: bool,
    is_symlink: bool,
    required_owner: u32,
) -> Result<(), StageError> {
    if is_symlink || !is_dir {
        return Err(StageError::new(
            ErrorCode::LifecycleInvalidTransition,
            Phase::Preflight,
            "trim state directory must be a real directory (not a symlink)",
        )
        .with_details(json!({"reason": "provisioning_insecure_file"})));
    }
    if dir_uid != required_owner {
        return Err(StageError::new(
            ErrorCode::LifecycleInvalidTransition,
            Phase::Preflight,
            format!("trim state directory owned by uid {dir_uid} (expected uid {required_owner})"),
        )
        .with_details(json!({"reason": "provisioning_insecure_file"})));
    }
    if mode & 0o777 != 0o700 {
        return Err(StageError::new(
            ErrorCode::LifecycleInvalidTransition,
            Phase::Preflight,
            format!(
                "trim state directory mode {:04o} must be 0700",
                mode & 0o777
            ),
        )
        .with_details(json!({"reason": "provisioning_insecure_file"})));
    }
    Ok(())
}

/// Validate metadata of `trim/provisioning-<uid>.json` (regular file, not symlink, owned by
/// helper root/effective owner, mode 0600).
pub fn validate_provisioning_metadata(
    file_uid: u32,
    mode: u32,
    is_regular: bool,
    is_symlink: bool,
    required_owner: u32,
) -> Result<(), StageError> {
    if is_symlink || !is_regular {
        return Err(StageError::new(
            ErrorCode::LifecycleInvalidTransition,
            Phase::Preflight,
            "provisioning record must be a regular file (not a symlink)",
        )
        .with_details(json!({"reason": "provisioning_insecure_file"})));
    }
    if file_uid != required_owner {
        return Err(StageError::new(
            ErrorCode::LifecycleInvalidTransition,
            Phase::Preflight,
            format!("provisioning record owned by uid {file_uid} (expected uid {required_owner})"),
        )
        .with_details(json!({"reason": "provisioning_insecure_file"})));
    }
    if mode & 0o777 != 0o600 {
        return Err(StageError::new(
            ErrorCode::LifecycleInvalidTransition,
            Phase::Preflight,
            format!("provisioning record mode {:04o} must be 0600", mode & 0o777),
        )
        .with_details(json!({"reason": "provisioning_insecure_file"})));
    }
    Ok(())
}

/// Strictly parse `trim/provisioning-<uid>.json` under `deny_unknown_fields` and bind `uid`.
pub fn parse_provisioning_record(text: &str, uid: u32) -> Result<ProvisioningRecord, StageError> {
    let record: ProvisioningRecord = serde_json::from_str(text).map_err(|error| {
        StageError::new(
            ErrorCode::LifecycleInvalidTransition,
            Phase::Preflight,
            format!("malformed provisioning record for uid {uid}: {error}"),
        )
        .with_details(json!({"reason": "provisioning_malformed"}))
    })?;
    if record.schema_version != PROVISIONING_SCHEMA_VERSION {
        return Err(StageError::new(
            ErrorCode::LifecycleInvalidTransition,
            Phase::Preflight,
            format!(
                "unsupported provisioning record schema version {} for uid {uid}",
                record.schema_version
            ),
        )
        .with_details(json!({"reason": "provisioning_malformed"})));
    }
    if record.uid != uid {
        return Err(StageError::new(
            ErrorCode::LifecycleInvalidTransition,
            Phase::Preflight,
            format!(
                "provisioning record uid {} does not match requested uid {uid}",
                record.uid
            ),
        )
        .with_details(json!({"reason": "provisioning_uid_mismatch"})));
    }
    Ok(record)
}

/// One reason the trim state blocks a legacy or installer operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEntry {
    pub entry: String,
    pub reason: &'static str,
}

/// Every pending entry in `<state_dir>/trim/`, sorted by entry name. An absent `trim/` directory
/// is the only state with no entries; an unreadable one yields a single `trim_unreadable` entry.
pub fn pending_trim_entries(state_dir: &Path) -> Vec<PendingEntry> {
    let dir = trim_dir(state_dir);
    let metadata = match std::fs::symlink_metadata(&dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(_) => return vec![pending(TRIM_DIR_NAME, "trim_unreadable")],
    };
    if !metadata.is_dir() {
        return vec![pending(TRIM_DIR_NAME, "trim_not_directory")];
    }
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(_) => return vec![pending(TRIM_DIR_NAME, "trim_unreadable")],
    };
    let mut out = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            out.push(pending(TRIM_DIR_NAME, "trim_unreadable"));
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            out.push(pending("<non-utf8>", "unknown_entry"));
            continue;
        };
        if let Some(reason) = classify(&dir, &name) {
            out.push(pending(&name, reason));
        }
    }
    out.sort_by(|a, b| a.entry.cmp(&b.entry));
    out
}

/// Refuse with `daemon.recovery_required` (reason `bare_tx_pending`) when any trim entry is
/// pending; `operation` names the refused verb in the message.
pub fn ensure_no_pending_trim(state_dir: &Path, operation: &str) -> Result<(), StageError> {
    let pending = pending_trim_entries(state_dir);
    if pending.is_empty() {
        return Ok(());
    }
    let entries: Vec<_> = pending
        .iter()
        .map(|entry| json!({"entry": entry.entry, "reason": entry.reason}))
        .collect();
    Err(StageError::new(
        ErrorCode::DaemonRecoveryRequired,
        Phase::Preflight,
        format!(
            "{operation} refused: trim state is pending ({}); run `stage recover --mode bare --status`",
            pending
                .iter()
                .map(|entry| format!("{} {}", entry.entry, entry.reason))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    )
    .with_details(json!({"reason": "bare_tx_pending", "entries": entries})))
}

/// Active Twin tx files in `<state_dir>/trim/`. Legacy baseline ops (`snapshot-baseline`,
/// `restore-baseline`, `verify-baseline`) must refuse while any active Twin tx exists so the
/// legacy `baseline-<uid>.json` cannot record or replay trimmed state (§0.21).
pub fn active_twin_tx_entries(state_dir: &Path) -> Vec<String> {
    let dir = trim_dir(state_dir);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !uid_suffix(&name, "tx-", ".json") {
            continue;
        }
        let path = dir.join(&name);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        if value.get("mode").and_then(serde_json::Value::as_str) == Some("twin")
            && value.get("state").and_then(serde_json::Value::as_str) == Some("active")
        {
            out.push(name);
        }
    }
    out.sort();
    out
}

/// Fence for the three legacy baseline ops (`snapshot-baseline`, `restore-baseline`,
/// `verify-baseline`): refuses pending/failed/corrupt/unreadable `trim/` (`bare_tx_pending`)
/// AND refuses any `active` Twin tx (`twin_tx_active`) per §0.21.
pub fn ensure_legacy_baseline_allowed(state_dir: &Path, operation: &str) -> Result<(), StageError> {
    ensure_no_pending_trim(state_dir, operation)?;
    let active_twin = active_twin_tx_entries(state_dir);
    if active_twin.is_empty() {
        return Ok(());
    }
    Err(StageError::new(
        ErrorCode::DaemonRecoveryRequired,
        Phase::Preflight,
        format!(
            "{operation} refused: active Twin trim transaction present ({})",
            active_twin.join(", ")
        ),
    )
    .with_details(json!({"reason": "twin_tx_active", "entries": active_twin})))
}

fn pending(entry: &str, reason: &'static str) -> PendingEntry {
    PendingEntry {
        entry: entry.to_owned(),
        reason,
    }
}

fn uid_suffix(name: &str, prefix: &str, suffix: &str) -> bool {
    name.strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
        .is_some_and(|uid| !uid.is_empty() && uid.bytes().all(|byte| byte.is_ascii_digit()))
}

/// `None` when the entry does not block; otherwise the reason it does.
fn classify(dir: &Path, name: &str) -> Option<&'static str> {
    if uid_suffix(name, "tx-", ".lock")
        || uid_suffix(name, "provisioning-", ".json")
        || uid_suffix(name, "baseline-", ".json")
        || name == "trim-history.jsonl"
    {
        return None;
    }
    if uid_suffix(name, "tx-", ".json") {
        return tx_reason(&dir.join(name));
    }
    if name.starts_with("tx-") && name.contains(".corrupt-") {
        return Some("corrupt_unacknowledged");
    }
    Some("unknown_entry")
}

fn tx_reason(path: &Path) -> Option<&'static str> {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return Some("tx_unreadable");
    };
    if !metadata.is_file() {
        return Some("tx_not_regular_file");
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return Some("tx_unreadable");
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Some("tx_corrupt");
    };
    let state = value.get("state").and_then(serde_json::Value::as_str);
    let mode = value.get("mode").and_then(serde_json::Value::as_str);
    match (mode, state) {
        (Some("bare" | "twin"), Some("restored" | "aborted")) | (Some("twin"), Some("active")) => {
            None
        }
        (Some("bare" | "twin"), Some(_)) => Some("tx_pending"),
        _ => Some("tx_corrupt"),
    }
}
