//! The per-attempt policy file the engine writes for the agent (contract §3.2). The agent trusts
//! it by ownership, not by signature: written by the owner uid, never writable by the agent.

use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;
use stage_core::error::{ErrorCode, Phase, StageError};

use crate::limits::Timeouts;

pub const POLICY_SCHEMA_VERSION: u32 = 1;
/// A policy file is a few KiB of engine-written JSON; larger is refused unread.
pub const MAX_POLICY_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverPolicy {
    pub schema_version: u32,
    pub run_id: String,
    pub attempt_id: String,
    pub target_uid: u32,
    pub owner_uid: u32,
    pub lab_gid: u32,
    pub session: SessionPolicy,
    pub broker: BrokerPolicy,
    pub run_root: PathBuf,
    pub workspace: PathBuf,
    pub artifacts: PathBuf,
    pub deadline_unix_ms: u64,
    pub launch: LaunchPolicy,
    pub attach: AttachPolicy,
    pub declared: Declared,
    pub limits: Timeouts,
    pub redaction: RedactionPolicy,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPolicy {
    pub asid: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerPolicy {
    pub pid: u32,
    pub start_identity: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPolicy {
    pub allowed_paths: Vec<PathBuf>,
    pub allowed_bundle_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachPolicy {
    pub allowed_bundle_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declared {
    /// Resolved `CapabilityRequirement`s; enforced from slice 4.
    pub requirements: Vec<Value>,
    pub entry: DeclaredEntry,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredEntry {
    pub kind: String,
    pub name: String,
    pub pointer: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionPolicy {
    pub known_secrets_sha256: Vec<String>,
}

/// Stat facts of the policy file, separated from the stat call so the rule is testable purely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyFileMeta {
    pub is_file: bool,
    pub uid: u32,
    pub mode: u32,
}

/// The file must be a regular file owned by the owner uid, that owner must not be the agent
/// itself (the agent could rewrite it), and neither group nor others may write or read it
/// beyond the lab group's read bit.
pub fn check_policy_meta(
    meta: &PolicyFileMeta,
    owner_uid: u32,
    euid: u32,
) -> Result<(), &'static str> {
    let mode = meta.mode & 0o777;
    if !meta.is_file {
        Err("policy is not a regular file")
    } else if meta.uid != owner_uid {
        Err("policy is not owned by the owner uid")
    } else if owner_uid == euid {
        Err("policy is writable by the agent's own uid")
    } else if mode & 0o027 != 0 {
        Err("policy is writable by the group or accessible to others")
    } else {
        Ok(())
    }
}

fn refused(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::PolicyGuardRefused, Phase::Preflight, message)
}

/// Parse policy text strictly (unknown fields, wrong schema, wrong target uid are refusals).
pub fn parse_policy(text: &[u8], euid: u32) -> Result<DriverPolicy, StageError> {
    let policy: DriverPolicy = serde_json::from_slice(text)
        .map_err(|error| refused(format!("policy file is malformed: {error}")))?;
    if policy.schema_version != POLICY_SCHEMA_VERSION {
        return Err(refused("policy schema version is not supported"));
    }
    if policy.target_uid != euid {
        return Err(refused("policy names another target uid"));
    }
    Ok(policy)
}

/// Read and validate the policy at `path` before the agent creates anything (§2.2 step 1).
/// `expected_owner` is the uid the engine runs as; the file's own claim is never trusted for it.
/// The file's ownership and mode are judged before a byte of it is parsed.
pub fn load_policy(
    path: &Path,
    euid: u32,
    expected_owner: u32,
) -> Result<DriverPolicy, StageError> {
    // O_NOFOLLOW refuses a symlink; O_NONBLOCK keeps a FIFO from blocking before the type check.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| refused(format!("open policy {}: {error}", path.display())))?;
    let metadata = file
        .metadata()
        .map_err(|error| refused(format!("stat policy: {error}")))?;
    check_policy_meta(
        &PolicyFileMeta {
            is_file: metadata.is_file(),
            uid: metadata.uid(),
            mode: metadata.mode(),
        },
        expected_owner,
        euid,
    )
    .map_err(refused)?;
    if metadata.len() > MAX_POLICY_BYTES {
        return Err(refused("policy file exceeds the size limit"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_POLICY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| refused(format!("read policy: {error}")))?;
    let policy = parse_policy(&bytes, euid)?;
    if policy.owner_uid != expected_owner {
        return Err(refused(
            "policy names a different owner uid than the engine's",
        ));
    }
    Ok(policy)
}
