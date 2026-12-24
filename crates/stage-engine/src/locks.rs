/// Functions in this module that own durable writes and emit exactly one observation per write.
#[doc(hidden)]
pub const DURABLE_PRIMITIVES: &[&str] = &[
    "open_private_file_inner",
    "write_holder_atomic_inner",
    "remove_file_if_present_inner",
    "write_lock_holder_inner",
    "clear_lock_file_inner",
];

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use stage_core::durable::{self, DurableWriteClass};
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

/// Result of inspecting the host lease file and its claim flock without mutating it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseInspection {
    pub holder: Option<LeaseHolder>,
    pub holder_file_present: bool,
    pub holder_file_corrupt: bool,
    pub claim_held: bool,
    pub stale: bool,
}

/// Result of inspecting a runtime stage/workspace lock file and its flock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeLockInspection {
    pub file: String,
    pub holder: Option<LockHolder>,
    pub os_locked: bool,
    pub stale: bool,
    pub problem: Option<String>,
}

fn lease_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Lease, message)
}

fn io_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Lease, message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemLocality {
    Local,
    NonLocal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountClassification {
    pub mount_point: String,
    pub fs_type: String,
    pub locality: FilesystemLocality,
}

fn decode_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
}

fn path_matches_mount(target: &str, mount_point: &str) -> bool {
    target == mount_point
        || (mount_point == "/" && target.starts_with('/'))
        || target
            .strip_prefix(mount_point)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn classify_linux_fs_type(fs_type: &str) -> Result<FilesystemLocality, String> {
    let lower = fs_type.trim().to_ascii_lowercase();
    let non_local = lower.starts_with("nfs")
        || lower.starts_with("cifs")
        || lower.starts_with("smb")
        || lower.starts_with("fuse.")
        || lower == "fuse"
        || lower == "autofs"
        || lower == "9p"
        || lower == "ceph"
        || lower == "davfs"
        || lower == "afs"
        || lower == "glusterfs"
        || lower == "lustre"
        || lower == "gpfs"
        || lower == "beegfs"
        || lower == "v9fs";
    if non_local {
        return Ok(FilesystemLocality::NonLocal);
    }
    let local = matches!(
        lower.as_str(),
        "ext2"
            | "ext3"
            | "ext4"
            | "xfs"
            | "btrfs"
            | "zfs"
            | "tmpfs"
            | "ramfs"
            | "overlay"
            | "squashfs"
            | "erofs"
            | "f2fs"
            | "jfs"
            | "reiserfs"
            | "vfat"
            | "exfat"
            | "ntfs"
            | "ntfs3"
            | "hfs"
            | "hfsplus"
            | "apfs"
            | "devtmpfs"
            | "devpts"
            | "proc"
            | "sysfs"
            | "cgroup"
            | "cgroup2"
            | "mqueue"
            | "hugetlbfs"
            | "debugfs"
            | "tracefs"
            | "securityfs"
            | "configfs"
            | "fusectl"
            | "pstore"
            | "efivarfs"
            | "binfmt_misc"
            | "nsfs"
    );
    if local {
        Ok(FilesystemLocality::Local)
    } else {
        Err(format!(
            "unknown or unclassified filesystem type '{fs_type}'"
        ))
    }
}

pub fn classify_linux_mountinfo(
    mountinfo: &str,
    path: &str,
) -> Result<MountClassification, String> {
    let mut best: Option<(usize, String, String)> = None;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(mount_point) = left.split_whitespace().nth(4) else {
            continue;
        };
        let Some(fs_type) = right.split_whitespace().next() else {
            continue;
        };
        let mount_point = decode_mount_path(mount_point);
        if path_matches_mount(path, &mount_point)
            && best
                .as_ref()
                .is_none_or(|(len, _, _)| mount_point.len() > *len)
        {
            best = Some((mount_point.len(), mount_point, fs_type.to_ascii_lowercase()));
        }
    }
    let Some((_, mount_point, fs_type)) = best else {
        return Err(format!("no mountinfo entry matches '{}'", path));
    };
    let locality = classify_linux_fs_type(&fs_type)?;
    Ok(MountClassification {
        mount_point,
        fs_type,
        locality,
    })
}

pub fn classify_macos_mount_table(table: &str, path: &str) -> Result<MountClassification, String> {
    let mut best: Option<(usize, String, String, bool)> = None;
    for line in table.lines() {
        let Some((_source, rest)) = line.split_once(" on ") else {
            continue;
        };
        let Some((mount_point, flags_part)) = rest.rsplit_once(" (") else {
            continue;
        };
        let flags_part = flags_part.trim_end_matches(')');
        let flags: Vec<&str> = flags_part
            .split(',')
            .map(str::trim)
            .filter(|flag| !flag.is_empty())
            .collect();
        if flags.is_empty() {
            continue;
        }
        let mount_point = decode_mount_path(mount_point);
        if path_matches_mount(path, &mount_point)
            && best
                .as_ref()
                .is_none_or(|(len, _, _, _)| mount_point.len() > *len)
        {
            let local = flags.contains(&"local");
            let fs_type = flags.first().copied().unwrap_or("unknown").to_owned();
            best = Some((mount_point.len(), mount_point, fs_type, local));
        }
    }
    let Some((_, mount_point, fs_type, local)) = best else {
        return Err(format!("no mount table entry matches '{}'", path));
    };
    Ok(MountClassification {
        mount_point,
        fs_type,
        locality: if local {
            FilesystemLocality::Local
        } else {
            FilesystemLocality::NonLocal
        },
    })
}

fn classify_path_locality(path: &Path) -> Result<MountClassification, StageError> {
    let target = path.to_string_lossy();
    #[cfg(target_os = "linux")]
    let classification = {
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|error| io_error(format!("read /proc/self/mountinfo: {error}")))?;
        classify_linux_mountinfo(&mountinfo, &target)
            .map_err(|message| io_error(format!("classify filesystem: {message}")))
    };
    #[cfg(target_os = "macos")]
    let classification = {
        let output = std::process::Command::new("mount")
            .output()
            .map_err(|error| io_error(format!("read mount table: {error}")))?;
        if !output.status.success() {
            return Err(io_error(format!(
                "read mount table: mount exited with {}",
                output.status
            )));
        }
        let table = String::from_utf8_lossy(&output.stdout);
        classify_macos_mount_table(&table, &target)
            .map_err(|message| io_error(format!("classify filesystem: {message}")))
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let classification: Result<MountClassification, StageError> = Err(io_error(
        "local filesystem detection is unsupported on this platform; refusing to assume local",
    ));
    classification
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
    let classification = classify_path_locality(&canonical)?;
    if classification.locality == FilesystemLocality::NonLocal {
        let mut error = io_error(format!(
            "filesystem '{}' mounted at '{}' is not local; advisory locks require a local filesystem",
            classification.fs_type, classification.mount_point
        ));
        error.details = serde_json::json!({
            "reason": "non_local_filesystem",
            "filesystem": classification.fs_type,
            "mount_point": classification.mount_point,
            "path": canonical,
        });
        return Err(error);
    }
    Ok(())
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
            file.unlock()
                .map_err(|error| io_error(format!("unlock lock claim probe: {error}")))?;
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
    durable::tag(
        "lock.open_private_file",
        DurableWriteClass::Authoritative,
        open_private_file_inner(path, create_parent),
    )
}

fn open_private_file_inner(path: &Path, create_parent: bool) -> Result<File, StageError> {
    if create_parent {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                stage_platform::store::ensure_private_dir(parent)?;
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
    let file = options
        .open(path)
        .map_err(|error| io_error(format!("open lock file: {error}")))?;
    durable::observe("lock.open_private_file", DurableWriteClass::Authoritative)
        .map_err(|error| io_error(format!("open lock file: {error}")))?;
    Ok(file)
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
    durable::tag(
        "lock.write_holder_atomic",
        DurableWriteClass::Authoritative,
        write_holder_atomic_inner(path, value),
    )
}

fn write_holder_atomic_inner(path: &Path, value: &impl Serialize) -> Result<(), StageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            stage_platform::store::ensure_private_dir(parent)?;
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
    durable::observe("lock.write_holder_atomic", DurableWriteClass::Authoritative)
        .map_err(|error| io_error(format!("publish lock file: {error}")))?;
    Ok(())
}

fn remove_file_if_present(path: &Path) -> Result<(), StageError> {
    durable::tag(
        "lock.remove_file_if_present",
        DurableWriteClass::Authoritative,
        remove_file_if_present_inner(path),
    )
}

fn remove_file_if_present_inner(path: &Path) -> Result<(), StageError> {
    match fs::remove_file(path) {
        Ok(()) => {
            durable::observe(
                "lock.remove_file_if_present",
                DurableWriteClass::Authoritative,
            )
            .map_err(|error| io_error(format!("remove lock file: {error}")))?;
            Ok(())
        }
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

#[derive(Debug)]
struct LockedFile {
    file: File,
}

impl LockedFile {
    fn new(file: File) -> Self {
        Self { file }
    }

    fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    fn try_clone(&self) -> std::io::Result<File> {
        self.file.try_clone()
    }

    fn unlock(&self) -> Result<(), StageError> {
        self.file
            .unlock()
            .map_err(|error| io_error(format!("unlock lock file: {error}")))
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        stage_core::error::best_effort(self.file.unlock(), "locks.locked_file_drop_unlock");
    }
}

pub struct HostClaimGuard {
    file: LockedFile,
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
        stage_core::error::best_effort(self.file.unlock(), "locks.host_claim_guard_drop_unlock");
    }
}

#[derive(Debug)]
pub struct HostLease {
    path: PathBuf,
    claim: Mutex<Option<LockedFile>>,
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

    /// Inspect the recorded holder and claim flock without changing either.
    /// The flock is the only liveness signal; holder metadata (including pid and TTL)
    /// is informational and stale whenever the flock is not held.
    pub fn inspect(&self) -> Result<LeaseInspection, StageError> {
        let holder_file_present = self.path.is_file();
        let text = if holder_file_present {
            fs::read_to_string(&self.path).map_err(|error| {
                io_error(format!(
                    "read host lease {} for inspection: {error}",
                    self.path.display()
                ))
            })?
        } else {
            String::new()
        };
        let holder = serde_json::from_str::<LeaseHolder>(&text).ok();
        let holder_file_corrupt =
            holder_file_present && !text.trim().is_empty() && holder.is_none();
        let claim_held = probe_claim_lock(&self.claim_path())?;
        let stale = holder_file_present && !claim_held;
        Ok(LeaseInspection {
            holder,
            holder_file_present,
            holder_file_corrupt,
            claim_held,
            stale,
        })
    }

    pub fn claim_held(&self) -> Result<bool, StageError> {
        probe_claim_lock(&self.claim_path())
    }

    pub fn try_claim(&self) -> Result<Option<HostClaimGuard>, StageError> {
        let claim_path = self.claim_path();
        let file = open_private_file(&claim_path, true)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(HostClaimGuard {
                file: LockedFile::new(file),
                path: self.path.clone(),
            })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => {
                Err(io_error(format!("lock host lease claim: {error}")))
            }
        }
    }

    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    #[doc(hidden)]
    pub fn claim_handle(&self) -> Option<File> {
        self.claim
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().and_then(|file| file.try_clone().ok()))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "lease acquisition records owner, holder, stage, reason, ttl and probe in one call"
    )]
    pub fn acquire(
        &self,
        owner: &str,
        op_id: &str,
        stage: &str,
        reason: &str,
        ttl_secs: u64,
        now_unix: u64,
        _probe: &dyn ProcessProbe,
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
        let held_claim = guard.is_some();
        let new_claim = if !held_claim {
            let claim_file = open_private_file(&self.claim_path(), true)?;
            match claim_file.try_lock() {
                Ok(()) => Some(LockedFile::new(claim_file)),
                Err(TryLockError::WouldBlock) => {
                    return Err(match read_holder_lenient(&self.path) {
                        Some(holder) => conflict_error(&holder, "lease_active"),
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
        // Once the claim flock is newly acquired no live holder exists anywhere; any
        // existing holder record is stale regardless of its TTL or recorded pid.
        let acquired_at_unix = match &existing {
            Some(holder) if held_claim && holder.owner == owner => holder.acquired_at_unix,
            Some(holder) if held_claim => {
                return Err(conflict_error(holder, "lease_active"));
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
        if let Err(error) = write_holder_atomic(&self.path, &holder) {
            if let Err(cleanup_error) = remove_file_if_present(&self.path) {
                let mut merged = error;
                merged.details = serde_json::json!({
                    "cleanup_error": cleanup_error.message,
                });
                return Err(merged);
            }
            return Err(error);
        }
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
            if let Some(file) = guard.take() {
                file.unlock()?;
            }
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
                let claim_file = LockedFile::new(claim_file);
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
                claim_file.unlock()?;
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

impl Drop for HostLease {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.claim.lock() {
            if let Some(file) = guard.take() {
                stage_core::error::best_effort(file.unlock(), "locks.host_lease_drop_unlock");
            }
        }
    }
}

#[derive(Debug)]
pub struct StageLock {
    path: PathBuf,
    name: String,
    held: Mutex<Option<(LockedFile, LockHolder)>>,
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
    durable::tag(
        "lock.write_lock_holder",
        DurableWriteClass::Authoritative,
        write_lock_holder_inner(file, holder),
    )
}

fn write_lock_holder_inner(file: &mut File, holder: &LockHolder) -> Result<(), StageError> {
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
        .map_err(|error| io_error(format!("sync lock holder: {error}")))?;
    durable::observe("lock.write_lock_holder", DurableWriteClass::Authoritative)
        .map_err(|error| io_error(format!("write lock holder: {error}")))?;
    Ok(())
}

fn clear_lock_file(file: &mut File) -> Result<(), StageError> {
    durable::tag(
        "lock.clear_lock_file",
        DurableWriteClass::Authoritative,
        clear_lock_file_inner(file),
    )
}

fn clear_lock_file_inner(file: &mut File) -> Result<(), StageError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|error| io_error(format!("seek lock file: {error}")))?;
    file.set_len(0)
        .map_err(|error| io_error(format!("truncate lock file: {error}")))?;
    file.sync_all()
        .map_err(|error| io_error(format!("sync lock file: {error}")))?;
    durable::observe("lock.clear_lock_file", DurableWriteClass::Authoritative)
        .map_err(|error| io_error(format!("clear lock file: {error}")))?;
    Ok(())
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

    #[doc(hidden)]
    pub fn held_handle(&self) -> Option<File> {
        self.held
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().and_then(|(file, _)| file.try_clone().ok()))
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
                file.unlock()
                    .map_err(|error| io_error(format!("unlock stage lock probe: {error}")))?;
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
        let file = open_private_file(&self.path, true)?;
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
        let mut file = LockedFile::new(file);
        let holder = LockHolder {
            schema_version: LOCK_SCHEMA_VERSION,
            name: self.name.clone(),
            owner: owner.to_owned(),
            op_id: op_id.to_owned(),
            pid,
            acquired_at_unix: now_unix,
        };
        write_lock_holder(file.file_mut(), &holder)?;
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
            clear_lock_file(file.file_mut())?;
            if let Some((file, _)) = guard.take() {
                file.unlock()?;
            }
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
        let file = open_private_file(&self.path, true)?;
        match file.try_lock() {
            Ok(()) => {
                let mut file = LockedFile::new(file);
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
                clear_lock_file(file.file_mut())?;
                file.unlock()?;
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
                drop(clear_lock_file(file.file_mut()));
                stage_core::error::best_effort(file.unlock(), "locks.stage_lock_drop_unlock");
            }
        }
    }
}

/// Inspect non-empty runtime stage/workspace lock metadata files. The OS flock on
/// each lock file is the sole liveness source; holder metadata is informational.
/// Unreadable runtime lock directories or files are returned as errors with paths.
pub fn inspect_runtime_locks(
    runtime_root: &Path,
) -> Result<Vec<RuntimeLockInspection>, StageError> {
    let locks_dir = runtime_root.join("locks");
    let entries = match fs::read_dir(&locks_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(io_error(format!(
                "read runtime locks directory {}: {error}",
                locks_dir.display()
            )))
        }
    };
    let mut inspections = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            io_error(format!(
                "read runtime locks directory {}: {error}",
                locks_dir.display()
            ))
        })?;
        let path = entry.path();
        let file = entry.file_name().to_string_lossy().into_owned();
        if !file.ends_with(".lock") {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| io_error(format!("stat runtime lock {}: {error}", path.display())))?;
        if metadata.file_type().is_symlink() {
            return Err(io_error(format!(
                "runtime lock {} is a symlink",
                path.display()
            )));
        }
        if !metadata.is_file() {
            continue;
        }
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(io_error(format!(
                    "read runtime lock {}: {error}",
                    path.display()
                )))
            }
        };
        if text.trim().is_empty() {
            continue;
        }
        let holder = serde_json::from_str::<LockHolder>(&text).ok();
        let mut os_locked = false;
        let mut problem: Option<String> = None;
        let stale;
        match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(file_handle) => match file_handle.try_lock() {
                Ok(()) => {
                    stage_core::error::best_effort(
                        file_handle.unlock(),
                        "locks.inspect_runtime_locks_unlock",
                    );
                    stale = true;
                    problem = Some(String::from("lock metadata remains without a live OS lock"));
                }
                Err(TryLockError::WouldBlock) => {
                    os_locked = true;
                    stale = false;
                }
                Err(TryLockError::Error(error)) => {
                    return Err(io_error(format!(
                        "probe runtime lock claim {}: {error}",
                        path.display()
                    )))
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(io_error(format!(
                    "open runtime lock {} for inspection: {error}",
                    path.display()
                )))
            }
        }
        inspections.push(RuntimeLockInspection {
            file,
            holder,
            os_locked,
            stale,
            problem,
        });
    }
    inspections.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(inspections)
}
