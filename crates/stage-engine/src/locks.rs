#![allow(clippy::result_large_err)]

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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

fn is_non_local_filesystem_kind(kind: &str) -> bool {
    let lower = kind.trim().to_ascii_lowercase();
    lower.starts_with("nfs")
        || lower.contains("cifs")
        || lower.contains("smb")
        || lower.starts_with("afp")
        || lower.contains("webdav")
        || lower.contains("davfs")
        || lower.contains("sshfs")
        || lower.contains("rclone")
        || lower.contains("gluster")
        || lower.contains("ceph")
        || lower.contains("lustre")
        || lower.contains("gpfs")
        || lower.contains("beegfs")
        || lower.contains("fuse.s3")
        || lower.contains("fuse.gcs")
        || lower.starts_with("9p")
        || lower.contains("v9fs")
}

pub fn reject_non_local_filesystem(path: &Path, kind: &str) -> Result<(), StageError> {
    if is_non_local_filesystem_kind(kind) {
        let mut error = io_error(format!(
            "filesystem '{kind}' at '{}' is not local; advisory locks require a local filesystem",
            path.display()
        ));
        error.details = serde_json::json!({
            "reason": "non_local_filesystem",
            "filesystem": kind,
            "path": path,
        });
        return Err(error);
    }
    Ok(())
}

fn decode_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
}

#[cfg(target_os = "linux")]
fn filesystem_kind(path: &Path) -> Result<String, StageError> {
    let mounts = fs::read_to_string("/proc/mounts")
        .map_err(|error| io_error(format!("read /proc/mounts: {error}")))?;
    let target = path.to_string_lossy();
    let mut best: Option<(usize, String)> = None;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let Some(_device) = fields.next() else {
            continue;
        };
        let Some(mount_point) = fields.next() else {
            continue;
        };
        let Some(kind) = fields.next() else {
            continue;
        };
        let mount_point = decode_mount_path(mount_point);
        let is_prefix = target == mount_point
            || (mount_point == "/" && target.starts_with('/'))
            || target
                .strip_prefix(mount_point.as_str())
                .is_some_and(|rest| rest.starts_with('/'));
        if is_prefix
            && best
                .as_ref()
                .is_none_or(|(len, _)| mount_point.len() > *len)
        {
            best = Some((mount_point.len(), kind.to_ascii_lowercase()));
        }
    }
    match best {
        Some((_, kind)) => Ok(kind),
        None => Err(io_error(format!(
            "no mount entry found for '{}'",
            path.display()
        ))),
    }
}

#[cfg(not(target_os = "linux"))]
fn filesystem_kind(path: &Path) -> Result<String, StageError> {
    #[cfg(target_os = "macos")]
    let output = std::process::Command::new("stat")
        .args(["-f", "%T"])
        .arg(path)
        .output();
    #[cfg(not(target_os = "macos"))]
    return Ok(String::from("local"));
    #[cfg(target_os = "macos")]
    {
        let output = output.map_err(|error| io_error(format!("probe filesystem type: {error}")))?;
        if !output.status.success() {
            return Err(io_error(format!(
                "probe filesystem type: stat exited with {}",
                output.status
            )));
        }
        let kind = String::from_utf8_lossy(&output.stdout)
            .trim()
            .to_ascii_lowercase();
        if kind.is_empty() {
            return Err(io_error(format!(
                "probe filesystem type returned no type for '{}'",
                path.display()
            )));
        }
        Ok(kind)
    }
}

pub fn ensure_local_filesystem(path: &Path) -> Result<(), StageError> {
    let existing = path
        .ancestors()
        .find(|candidate| candidate.exists())
        .ok_or_else(|| io_error(format!("no existing ancestor for '{}'", path.display())))?;
    let canonical = existing.canonicalize().map_err(|error| {
        io_error(format!(
            "canonicalize '{}' for filesystem check: {error}",
            existing.display()
        ))
    })?;
    let kind = filesystem_kind(&canonical)?;
    reject_non_local_filesystem(&canonical, &kind)
}

fn probe_claim_lock(claim_path: &Path) -> Result<bool, StageError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    let file = match options.open(claim_path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(io_error(format!("open lock claim for probe: {error}"))),
    };
    match file.try_lock() {
        Ok(()) => {
            let _ignored = file.unlock();
            Ok(false)
        }
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(error)) => Err(io_error(format!("probe lock claim: {error}"))),
    }
}

fn read_holder_lenient(path: &Path) -> Option<LeaseHolder> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str::<LeaseHolder>(&text).ok()
}

fn read_lock_holder_lenient(path: &Path) -> Option<LockHolder> {
    let text = fs::read_to_string(path).ok()?;
    if text.trim().is_empty() {
        return None;
    }
    serde_json::from_str::<LockHolder>(&text).ok()
}

fn open_private_file(path: &Path, create_parent: bool) -> Result<File, StageError> {
    if create_parent {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|error| io_error(format!("create lock directory: {error}")))?;
            }
        }
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|error| io_error(format!("open lock file: {error}")))
}

fn temp_sibling(path: &Path, label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("lock"));
    path.with_file_name(format!(".{name}.{label}-{}-{nanos}", std::process::id()))
}

fn write_holder_atomic(path: &Path, value: &impl Serialize) -> Result<(), StageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|error| io_error(format!("create lock directory: {error}")))?;
        }
    }
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| io_error(format!("serialize lock: {error}")))?;
    text.push('\n');
    let tmp = temp_sibling(path, "tmp");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    {
        let mut file = options
            .open(&tmp)
            .map_err(|error| io_error(format!("create lock temp: {error}")))?;
        file.write_all(text.as_bytes())
            .map_err(|error| io_error(format!("write lock temp: {error}")))?;
        file.sync_all()
            .map_err(|error| io_error(format!("sync lock temp: {error}")))?;
    }
    if let Err(error) = fs::rename(&tmp, path) {
        if let Err(remove_error) = fs::remove_file(&tmp) {
            if remove_error.kind() != std::io::ErrorKind::NotFound {
                return Err(io_error(format!("clean lock temp: {remove_error}")));
            }
        }
        return Err(io_error(format!("publish lock file atomically: {error}")));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            #[cfg(unix)]
            {
                let dir = fs::File::open(parent)
                    .map_err(|error| io_error(format!("open lock directory for sync: {error}")))?;
                dir.sync_all()
                    .map_err(|error| io_error(format!("sync lock directory: {error}")))?;
            }
        }
    }
    Ok(())
}

fn remove_file_if_present(path: &Path) -> Result<(), StageError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(format!("remove lock file: {error}"))),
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

fn conflict_unreadable() -> StageError {
    let mut error = lease_error(
        ErrorCode::PolicyLeaseConflict,
        "host lease lock is held by another live operation",
    );
    error.details = serde_json::json!({"reason": "lease_lock_held"});
    error
}

pub struct HostClaimGuard {
    file: File,
    path: PathBuf,
}

impl HostClaimGuard {
    pub fn holder(&self) -> Option<LeaseHolder> {
        read_holder_lenient(&self.path)
    }

    pub fn release_holder(&self, owner: &str, op_id: &str) -> Result<(), StageError> {
        let owner = owner.trim();
        if owner.is_empty() {
            return Err(lease_error(
                ErrorCode::PolicyLeaseOwnerMismatch,
                "lease owner must not be empty",
            ));
        }
        if let Some(holder) = read_holder_lenient(&self.path) {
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
        remove_file_if_present(&self.path)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for HostClaimGuard {
    fn drop(&mut self) {
        let _ignored = self.file.unlock();
    }
}

#[derive(Debug)]
pub struct HostLease {
    path: PathBuf,
    claim: Mutex<Option<File>>,
}

impl HostLease {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            claim: Mutex::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn claim_path(&self) -> PathBuf {
        let name = self
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from(HOST_LEASE_FILE));
        self.path.with_file_name(format!(".{name}.lock"))
    }

    pub fn status(&self, _now_unix: u64) -> Result<Option<LeaseHolder>, StageError> {
        if !self.path.is_file() {
            return Ok(None);
        }
        if !probe_claim_lock(&self.claim_path())? {
            return Ok(None);
        }
        Ok(read_holder_lenient(&self.path))
    }

    pub fn claim_held(&self) -> Result<bool, StageError> {
        probe_claim_lock(&self.claim_path())
    }

    pub fn try_claim(&self) -> Result<Option<HostClaimGuard>, StageError> {
        let claim_path = self.claim_path();
        let file = open_private_file(&claim_path, true)?;
        for attempt in 0..10 {
            match file.try_lock() {
                Ok(()) => {
                    return Ok(Some(HostClaimGuard {
                        file,
                        path: self.path.clone(),
                    }))
                }
                Err(TryLockError::WouldBlock) if attempt < 9 => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(TryLockError::WouldBlock) => return Ok(None),
                Err(TryLockError::Error(error)) => {
                    return Err(io_error(format!("lock host lease claim: {error}")))
                }
            }
        }
        Ok(None)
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
        ensure_local_filesystem(&self.path)?;
        let mut guard = self
            .claim
            .lock()
            .map_err(|_| io_error("host lease mutex poisoned"))?;
        let new_claim = if guard.is_none() {
            let claim_file = open_private_file(&self.claim_path(), true)?;
            match claim_file.try_lock() {
                Ok(()) => Some(claim_file),
                Err(TryLockError::WouldBlock) => {
                    return Err(match read_holder_lenient(&self.path) {
                        Some(holder) => conflict_error(
                            &holder,
                            if now_unix < holder.expires_at_unix {
                                "lease_active"
                            } else {
                                "lease_expired_holder_alive"
                            },
                        ),
                        None => conflict_unreadable(),
                    });
                }
                Err(TryLockError::Error(error)) => {
                    return Err(io_error(format!("lock host lease claim: {error}")));
                }
            }
        } else {
            None
        };
        let existing = read_holder_lenient(&self.path);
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
        write_holder_atomic(&self.path, &holder)?;
        if let Some(claim_file) = new_claim {
            *guard = Some(claim_file);
        }
        Ok(holder)
    }

    pub fn release(&self, owner: &str, op_id: &str) -> Result<(), StageError> {
        let owner = owner.trim();
        if owner.is_empty() {
            return Err(lease_error(
                ErrorCode::PolicyLeaseOwnerMismatch,
                "lease owner must not be empty",
            ));
        }
        let mut guard = self
            .claim
            .lock()
            .map_err(|_| io_error("host lease mutex poisoned"))?;
        if guard.is_some() {
            if let Some(holder) = read_holder_lenient(&self.path) {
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
            remove_file_if_present(&self.path)?;
            *guard = None;
            return Ok(());
        }
        if let Some(holder) = read_holder_lenient(&self.path) {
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
        let claim_file = open_private_file(&self.claim_path(), true)?;
        match claim_file.try_lock() {
            Ok(()) => {
                if let Some(holder) = read_holder_lenient(&self.path) {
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
                remove_file_if_present(&self.path)?;
                drop(claim_file);
                Ok(())
            }
            Err(TryLockError::WouldBlock) => Err(lease_error(
                ErrorCode::PolicyLeaseConflict,
                "host lease claim is held by a live operation",
            )),
            Err(TryLockError::Error(error)) => {
                Err(io_error(format!("lock host lease claim: {error}")))
            }
        }
    }
}

#[derive(Debug)]
pub struct StageLock {
    path: PathBuf,
    name: String,
    held: Mutex<Option<(File, LockHolder)>>,
}

fn safe_lock_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

fn write_lock_holder(file: &mut File, holder: &LockHolder) -> Result<(), StageError> {
    let mut text = serde_json::to_string_pretty(holder)
        .map_err(|error| io_error(format!("serialize lock holder: {error}")))?;
    text.push('\n');
    file.seek(SeekFrom::Start(0))
        .map_err(|error| io_error(format!("seek lock file: {error}")))?;
    file.set_len(0)
        .map_err(|error| io_error(format!("truncate lock file: {error}")))?;
    file.write_all(text.as_bytes())
        .map_err(|error| io_error(format!("write lock holder: {error}")))?;
    file.sync_all()
        .map_err(|error| io_error(format!("sync lock holder: {error}")))
}

fn clear_lock_file(file: &mut File) -> Result<(), StageError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|error| io_error(format!("seek lock file: {error}")))?;
    file.set_len(0)
        .map_err(|error| io_error(format!("truncate lock file: {error}")))?;
    file.sync_all()
        .map_err(|error| io_error(format!("sync lock file: {error}")))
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
            held: Mutex::new(None),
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
            held: Mutex::new(None),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn holder(&self) -> Result<Option<LockHolder>, StageError> {
        let guard = self
            .held
            .lock()
            .map_err(|_| io_error("stage lock mutex poisoned"))?;
        if let Some((_, holder)) = guard.as_ref() {
            return Ok(Some(holder.clone()));
        }
        drop(guard);
        if !self.path.is_file() {
            return Ok(None);
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        let file = match options.open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_error(format!("open stage lock for probe: {error}"))),
        };
        match file.try_lock() {
            Ok(()) => {
                let _ignored = file.unlock();
                Ok(None)
            }
            Err(TryLockError::WouldBlock) => Ok(read_lock_holder_lenient(&self.path)),
            Err(TryLockError::Error(error)) => {
                Err(io_error(format!("probe stage lock claim: {error}")))
            }
        }
    }

    pub fn acquire(
        &self,
        owner: &str,
        op_id: &str,
        pid: u32,
        now_unix: u64,
        _probe: &dyn ProcessProbe,
    ) -> Result<LockHolder, StageError> {
        ensure_local_filesystem(&self.path)?;
        let mut guard = self
            .held
            .lock()
            .map_err(|_| io_error("stage lock mutex poisoned"))?;
        if let Some((_, existing)) = guard.as_ref() {
            if existing.owner == owner && existing.op_id == op_id {
                return Ok(existing.clone());
            }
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
        let mut file = open_private_file(&self.path, true)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                let holder = read_lock_holder_lenient(&self.path);
                let mut error = lease_error(
                    ErrorCode::DaemonBusy,
                    format!("lock '{}' is held by another operation", self.name),
                );
                error.details = match holder {
                    Some(holder) => serde_json::json!({
                        "reason": "lock_held",
                        "holder": holder,
                    }),
                    None => serde_json::json!({"reason": "lock_held_unreadable"}),
                };
                return Err(error);
            }
            Err(TryLockError::Error(error)) => {
                return Err(io_error(format!("lock stage lock file: {error}")));
            }
        }
        let holder = LockHolder {
            schema_version: LOCK_SCHEMA_VERSION,
            name: self.name.clone(),
            owner: owner.to_owned(),
            op_id: op_id.to_owned(),
            pid,
            acquired_at_unix: now_unix,
        };
        write_lock_holder(&mut file, &holder)?;
        *guard = Some((file, holder.clone()));
        Ok(holder)
    }

    pub fn release(&self, owner: &str, op_id: &str) -> Result<(), StageError> {
        let mut guard = self
            .held
            .lock()
            .map_err(|_| io_error("stage lock mutex poisoned"))?;
        if let Some((file, holder)) = guard.as_mut() {
            if holder.owner != owner || holder.op_id != op_id {
                return Err(lease_error(
                    ErrorCode::PolicyLeaseOwnerMismatch,
                    format!(
                        "lock '{}' is held by '{}'/'{}', not '{}'/'{}'",
                        self.name, holder.owner, holder.op_id, owner, op_id
                    ),
                ));
            }
            clear_lock_file(file)?;
            *guard = None;
            return Ok(());
        }
        if let Some(holder) = read_lock_holder_lenient(&self.path) {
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
        let mut file = open_private_file(&self.path, true)?;
        match file.try_lock() {
            Ok(()) => {
                if let Some(holder) = read_lock_holder_lenient(&self.path) {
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
                clear_lock_file(&mut file)?;
                drop(file);
                Ok(())
            }
            Err(TryLockError::WouldBlock) => Err(lease_error(
                ErrorCode::DaemonBusy,
                format!("lock '{}' is held by a live operation", self.name),
            )),
            Err(TryLockError::Error(error)) => {
                Err(io_error(format!("lock stage lock file: {error}")))
            }
        }
    }
}

impl Drop for StageLock {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.held.lock() {
            if let Some((mut file, _)) = guard.take() {
                drop(clear_lock_file(&mut file));
            }
        }
    }
}
