use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, StageError};

use crate::platform::ProcessProbe;

pub const LEASE_SCHEMA_VERSION: u32 = 1;
pub const HOST_LEASE_FILE: &str = "host.lease.json";
pub const LOCK_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseHolder {
    pub schema_version: u32,
    pub owner: String,
    pub op_id: String,
    pub stage: String,
    pub scope: String,
    pub reason: String,
    pub pid: u32,
    pub acquired_at_unix: u64,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockHolder {
    pub schema_version: u32,
    pub name: String,
    pub owner: String,
    pub op_id: String,
    pub pid: u32,
    pub acquired_at_unix: u64,
}

fn lease_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Lease, message)
}

fn io_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Lease, message)
}

fn read_json_file<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, StageError> {
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<T>(&text)
            .map(Some)
            .map_err(|error| io_error(format!("corrupt lock file: {error}"))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error(format!("read lock file: {error}"))),
    }
}

fn write_json_file(path: &Path, value: &impl Serialize) -> Result<(), StageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|error| io_error(format!("create lock directory: {error}")))?;
        }
    }
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| io_error(format!("serialize lock: {error}")))?;
    text.push('\n');
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| io_error(format!("write lock file: {error}")))?;
    file.write_all(text.as_bytes())
        .map_err(|error| io_error(format!("write lock file: {error}")))?;
    file.sync_all()
        .map_err(|error| io_error(format!("sync lock file: {error}")))?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct HostLease {
    path: PathBuf,
}

impl HostLease {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn status(&self, now_unix: u64) -> Result<Option<LeaseHolder>, StageError> {
        let _ = now_unix;
        read_json_file::<LeaseHolder>(&self.path)
    }

    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn acquire(
        &self,
        owner: &str,
        op_id: &str,
        stage: &str,
        reason: &str,
        ttl_secs: u64,
        now_unix: u64,
        probe: &dyn ProcessProbe,
    ) -> Result<LeaseHolder, StageError> {
        let owner = owner.trim();
        let reason = reason.trim();
        if owner.is_empty() {
            return Err(lease_error(
                ErrorCode::PolicyLeaseOwnerMismatch,
                "lease owner must not be empty",
            ));
        }
        if reason.is_empty() {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Lease,
                "lease reason must not be empty",
            ));
        }
        let existing = self.status(now_unix)?;
        let acquired_at_unix = match &existing {
            Some(holder) if holder.owner == owner => holder.acquired_at_unix,
            Some(holder) if now_unix < holder.expires_at_unix => {
                return Err(conflict_error(holder, "lease_active"));
            }
            Some(holder) if probe.alive(holder.pid) => {
                return Err(conflict_error(holder, "lease_expired_holder_alive"));
            }
            _ => now_unix,
        };
        let holder = LeaseHolder {
            schema_version: LEASE_SCHEMA_VERSION,
            owner: owner.to_owned(),
            op_id: op_id.to_owned(),
            stage: stage.to_owned(),
            scope: String::from("host"),
            reason: reason.to_owned(),
            pid: std::process::id(),
            acquired_at_unix,
            expires_at_unix: now_unix.saturating_add(ttl_secs),
        };
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|error| io_error(format!("create lease directory: {error}")))?;
        let tmp = parent.join(format!(
            ".host.lease.tmp-{}-{}",
            std::process::id(),
            now_unix
        ));
        write_json_file(&tmp, &holder)?;
        if let Err(error) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(io_error(format!("publish host lease atomically: {error}")));
        }
        Ok(holder)
    }

    pub fn release(&self, owner: &str, op_id: &str) -> Result<(), StageError> {
        let owner = owner.trim();
        if let Some(holder) = self.status(0)? {
            if holder.owner != owner || holder.op_id != op_id {
                return Err(lease_error(
                    ErrorCode::PolicyLeaseOwnerMismatch,
                    format!(
                        "host lease is held by '{}' for operation '{}', not '{}'/'{}'",
                        holder.owner, holder.op_id, owner, op_id
                    ),
                ));
            }
        }
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(io_error(format!("remove host lease: {error}"))),
        }
    }
}

fn conflict_error(holder: &LeaseHolder, reason: &str) -> StageError {
    let mut error = lease_error(
        ErrorCode::PolicyLeaseConflict,
        format!(
            "host lease held by '{}' until {} ({})",
            holder.owner, holder.expires_at_unix, holder.reason
        ),
    );
    error.details = serde_json::json!({
        "reason": reason,
        "holder": holder,
    });
    error
}

#[derive(Debug, Clone)]
pub struct StageLock {
    path: PathBuf,
    name: String,
}

fn safe_lock_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

impl StageLock {
    pub fn new(runtime_root: &Path, stage: &str) -> Result<Self, StageError> {
        if !safe_lock_component(stage) {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Lease,
                format!("invalid stage name '{stage}' for lock file"),
            ));
        }
        Ok(Self {
            path: runtime_root
                .join("locks")
                .join(format!("stage-{stage}.lock")),
            name: format!("stage-{stage}"),
        })
    }

    pub fn workspace(runtime_root: &Path, stage: &str) -> Result<Self, StageError> {
        if !safe_lock_component(stage) {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Lease,
                format!("invalid stage name '{stage}' for workspace lock"),
            ));
        }
        Ok(Self {
            path: runtime_root
                .join("locks")
                .join(format!("workspace-{stage}.lock")),
            name: format!("workspace-{stage}"),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn holder(&self) -> Result<Option<LockHolder>, StageError> {
        read_json_file::<LockHolder>(&self.path)
    }

    pub fn acquire(
        &self,
        owner: &str,
        op_id: &str,
        pid: u32,
        now_unix: u64,
        probe: &dyn ProcessProbe,
    ) -> Result<LockHolder, StageError> {
        let holder = LockHolder {
            schema_version: LOCK_SCHEMA_VERSION,
            name: self.name.clone(),
            owner: owner.to_owned(),
            op_id: op_id.to_owned(),
            pid,
            acquired_at_unix: now_unix,
        };
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| io_error(format!("create lock directory: {error}")))?;
        }
        match self.try_create(&holder) {
            Ok(()) => return Ok(holder),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io_error(format!("create lock file: {error}"))),
        }
        let existing = self.holder()?.ok_or_else(|| {
            lease_error(
                ErrorCode::DaemonBusy,
                format!("lock '{}' is held by an unreadable holder", self.name),
            )
        })?;
        if existing.owner == owner && existing.op_id == op_id {
            return Ok(existing);
        }
        if probe.alive(existing.pid) {
            let mut error = lease_error(
                ErrorCode::DaemonBusy,
                format!(
                    "lock '{}' is held by operation '{}' (pid {})",
                    self.name, existing.op_id, existing.pid
                ),
            );
            error.details = serde_json::json!({
                "reason": "lock_held",
                "holder": existing,
            });
            return Err(error);
        }
        let _ = fs::remove_file(&self.path);
        match self.try_create(&holder) {
            Ok(()) => Ok(holder),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let mut error = lease_error(
                    ErrorCode::DaemonBusy,
                    format!("lock '{}' was reclaimed concurrently", self.name),
                );
                error.details = serde_json::json!({"reason": "lock_held"});
                Err(error)
            }
            Err(error) => Err(io_error(format!("create lock file: {error}"))),
        }
    }

    fn try_create(&self, holder: &LockHolder) -> std::io::Result<()> {
        let mut text = serde_json::to_string_pretty(holder)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        text.push('\n');
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    pub fn release(&self, owner: &str, op_id: &str) -> Result<(), StageError> {
        if let Some(holder) = self.holder()? {
            if holder.owner != owner || holder.op_id != op_id {
                return Err(lease_error(
                    ErrorCode::PolicyLeaseOwnerMismatch,
                    format!(
                        "lock '{}' is held by '{}'/'{}', not '{}'/'{}'",
                        self.name, holder.owner, holder.op_id, owner, op_id
                    ),
                ));
            }
        }
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(io_error(format!("remove lock file: {error}"))),
        }
    }
}
