#![allow(clippy::result_large_err)]
//! Centralized durable filesystem primitives for stage-owned private state and user outputs.
//!
//! Every mutating primitive calls the durable observation seam exactly once on success so
//! fault-injection tests can cover each write boundary and policy checks can prove the seam.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use stage_core::durable::{self, DurableWriteClass};
use stage_core::error::{ErrorCode, Phase, StageError};

fn io_error(context: &str, error: std::io::Error) -> StageError {
    StageError::new(
        ErrorCode::HostIoError,
        Phase::Report,
        format!("{context}: {error}"),
    )
}

fn dir_sync(path: &Path) -> Result<(), StageError> {
    #[cfg(unix)]
    {
        let dir = File::open(path).map_err(|error| io_error("open directory for sync", error))?;
        dir.sync_all()
            .map_err(|error| io_error("sync directory", error))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(unix)]
fn set_file_mode(file: &File, mode: u32) -> Result<(), StageError> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|error| io_error("set file permissions", error))
}

#[cfg(not(unix))]
fn set_file_mode(_file: &File, _mode: u32) -> Result<(), StageError> {
    Ok(())
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new().create(path)
}

/// Create a stage-owned private directory tree with 0700 on newly created components only.
/// Existing directories (including user ancestors) are never chmodded.
pub fn ensure_private_dir(path: &Path) -> Result<(), StageError> {
    ensure_private_dir_class(path, DurableWriteClass::Authoritative)
}

fn ensure_private_dir_class(path: &Path, class: DurableWriteClass) -> Result<(), StageError> {
    durable::tag(
        "store.ensure_private_dir",
        class,
        ensure_private_dir_inner(path, class),
    )
}

fn ensure_private_dir_inner(path: &Path, class: DurableWriteClass) -> Result<(), StageError> {
    if path.exists() {
        if !path.is_dir() {
            return Err(io_error(
                "ensure private directory",
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("'{}' exists and is not a directory", path.display()),
                ),
            ));
        }
        return Ok(());
    }
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut current = path.to_path_buf();
    while !current.exists() {
        missing.push(current.clone());
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                current = parent.to_path_buf();
            }
            _ => break,
        }
    }
    for dir in missing.into_iter().rev() {
        match create_private_dir(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(io_error("create private directory", error)),
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            dir_sync(parent)?;
        }
    }
    durable::observe("store.ensure_private_dir", class)
        .map_err(|error| io_error("ensure private directory", error))?;
    Ok(())
}

/// Create a private 0700 directory and verify it is a real directory owned by `expected_uid`
/// with no group/other access. Existing paths are validated without chmodding.
pub fn create_private_dir_checked(path: &Path, expected_uid: u32) -> Result<(), StageError> {
    durable::tag(
        "store.create_private_dir_checked",
        DurableWriteClass::Authoritative,
        create_private_dir_checked_inner(path, expected_uid),
    )
}

fn create_private_dir_checked_inner(path: &Path, expected_uid: u32) -> Result<(), StageError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(io_error(
                    "create checked private directory",
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("'{}' is not a real directory", path.display()),
                    ),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                if metadata.uid() != expected_uid || metadata.permissions().mode() & 0o777 != 0o700
                {
                    return Err(io_error(
                        "checked private directory ownership/mode",
                        std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!(
                                "'{}' must be mode 0700 owned by uid {expected_uid} (found {:o} uid {})",
                                path.display(),
                                metadata.permissions().mode() & 0o777,
                                metadata.uid()
                            ),
                        ),
                    ));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or_else(|| {
                io_error(
                    "create checked private directory",
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent"),
                )
            })?;
            create_private_dir(path)
                .map_err(|error| io_error("create private directory", error))?;
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    if meta.uid() != expected_uid || meta.permissions().mode() & 0o777 != 0o700 {
                        return Err(io_error(
                            "created private directory ownership",
                            std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                format!(
                                    "'{}' must be mode 0700 owned by uid {expected_uid}",
                                    path.display()
                                ),
                            ),
                        ));
                    }
                }
            }
            if !parent.as_os_str().is_empty() {
                dir_sync(parent)?;
            }
            durable::observe(
                "store.create_private_dir_checked",
                DurableWriteClass::Authoritative,
            )
            .map_err(|error| io_error("create checked private directory", error))?;
            Ok(())
        }
        Err(error) => Err(io_error("stat private directory", error)),
    }
}

/// Atomically replace a private state file with `bytes`, ensuring private parents and 0600.
pub fn write_atomic_private(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StageError> {
    durable::tag(
        "store.write_atomic_private",
        DurableWriteClass::Authoritative,
        write_atomic_private_inner(
            path,
            bytes,
            mode,
            "store.write_atomic_private",
            DurableWriteClass::Authoritative,
        ),
    )
}

/// Atomically replace a derived view (rebuildable from the journal) with `bytes`.
pub fn write_derived_view(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StageError> {
    durable::tag(
        "store.write_derived_view",
        DurableWriteClass::DerivedView,
        write_atomic_private_inner(
            path,
            bytes,
            mode,
            "store.write_derived_view",
            DurableWriteClass::DerivedView,
        ),
    )
}

fn write_atomic_private_inner(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    boundary: &str,
    class: DurableWriteClass,
) -> Result<(), StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir_class(parent, class)?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("file"));
    let tmp = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        temp_suffix()
    ));
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        crate::test_io::record_open();
        let mut file = options
            .open(&tmp)
            .map_err(|error| io_error("create atomic temp file", error))?;
        file.write_all(bytes)
            .map_err(|error| io_error("write atomic temp file", error))?;
        file.sync_all()
            .map_err(|error| io_error("sync atomic temp file", error))?;
        set_file_mode(&file, mode)?;
    }
    if let Err(error) = fs::rename(&tmp, path) {
        if let Err(cleanup) = fs::remove_file(&tmp) {
            if cleanup.kind() != std::io::ErrorKind::NotFound {
                return Err(io_error(
                    &format!("replace atomically: {error}; clean temp: {cleanup}"),
                    error,
                ));
            }
        }
        return Err(io_error("replace atomically", error));
    }
    if !parent.as_os_str().is_empty() {
        dir_sync(parent)?;
    }
    durable::observe(boundary, class)
        .map_err(|error| io_error("write atomic private file", error))?;
    Ok(())
}

/// Atomically replace a user-requested output file without chmodding existing user directories.
pub fn write_atomic_user(path: &Path, bytes: &[u8]) -> Result<(), StageError> {
    durable::tag(
        "store.write_atomic_user",
        DurableWriteClass::Authoritative,
        write_atomic_user_inner(path, bytes),
    )
}

/// Atomically replace a user-requested output file with an explicit mode without chmodding
/// existing user directories.
pub fn write_atomic_user_with_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StageError> {
    durable::tag(
        "store.write_atomic_user_with_mode",
        DurableWriteClass::Authoritative,
        write_atomic_user_with_mode_inner(path, bytes, mode),
    )
}

fn write_atomic_user_with_mode_inner(
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() && !parent.exists() {
        fs::create_dir_all(parent).map_err(|error| io_error("create output directory", error))?;
    }
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("file"));
    let tmp = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        temp_suffix()
    ));
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        crate::test_io::record_open();
        let mut file = options
            .open(&tmp)
            .map_err(|error| io_error("create atomic temp file", error))?;
        file.write_all(bytes)
            .map_err(|error| io_error("write atomic temp file", error))?;
        file.sync_all()
            .map_err(|error| io_error("sync atomic temp file", error))?;
        set_file_mode(&file, mode)?;
    }
    if let Err(error) = fs::rename(&tmp, path) {
        if let Err(cleanup) = fs::remove_file(&tmp) {
            if cleanup.kind() != std::io::ErrorKind::NotFound {
                return Err(io_error(
                    &format!("replace atomically: {error}; clean temp: {cleanup}"),
                    error,
                ));
            }
        }
        return Err(io_error("replace atomically", error));
    }
    if !parent.as_os_str().is_empty() {
        dir_sync(parent)?;
    }
    durable::observe(
        "store.write_atomic_user_with_mode",
        DurableWriteClass::Authoritative,
    )
    .map_err(|error| io_error("write atomic user file", error))?;
    Ok(())
}

fn write_atomic_user_inner(path: &Path, bytes: &[u8]) -> Result<(), StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() && !parent.exists() {
        fs::create_dir_all(parent).map_err(|error| io_error("create output directory", error))?;
    }
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("file"));
    let tmp = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        temp_suffix()
    ));
    {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        crate::test_io::record_open();
        let mut file = options
            .open(&tmp)
            .map_err(|error| io_error("create atomic temp file", error))?;
        file.write_all(bytes)
            .map_err(|error| io_error("write atomic temp file", error))?;
        file.sync_all()
            .map_err(|error| io_error("sync atomic temp file", error))?;
        set_file_mode(&file, 0o600)?;
    }
    if let Err(error) = fs::rename(&tmp, path) {
        if let Err(cleanup) = fs::remove_file(&tmp) {
            if cleanup.kind() != std::io::ErrorKind::NotFound {
                return Err(io_error(
                    &format!("replace atomically: {error}; clean temp: {cleanup}"),
                    error,
                ));
            }
        }
        return Err(io_error("replace atomically", error));
    }
    if !parent.as_os_str().is_empty() {
        dir_sync(parent)?;
    }
    durable::observe("store.write_atomic_user", DurableWriteClass::Authoritative)
        .map_err(|error| io_error("write atomic user file", error))?;
    Ok(())
}

/// Append bytes to a private append-only file without syncing.
pub fn append_bytes_private(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StageError> {
    durable::tag(
        "store.append_bytes_private",
        DurableWriteClass::Authoritative,
        append_bytes_private_inner(path, bytes, mode),
    )
}

fn append_bytes_private_inner(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    crate::test_io::record_open();
    let mut file = options
        .open(path)
        .map_err(|error| io_error("open append file", error))?;
    file.write_all(bytes)
        .map_err(|error| io_error("append file", error))?;
    durable::observe(
        "store.append_bytes_private",
        DurableWriteClass::Authoritative,
    )
    .map_err(|error| io_error("append private file", error))?;
    Ok(())
}

/// Sync a file and its parent directory after external appends.
pub fn sync_file(path: &Path) -> Result<(), StageError> {
    durable::tag(
        "store.sync_file",
        DurableWriteClass::Authoritative,
        sync_file_inner(path),
    )
}

fn sync_file_inner(path: &Path) -> Result<(), StageError> {
    crate::test_io::record_open();
    let file = OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(|error| io_error("open file for sync", error))?;
    file.sync_all()
        .map_err(|error| io_error("sync file", error))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            dir_sync(parent)?;
        }
    }
    durable::observe("store.sync_file", DurableWriteClass::Authoritative)
        .map_err(|error| io_error("sync file", error))?;
    Ok(())
}

/// Remove a file if it exists.
pub fn remove_file_if_exists(path: &Path) -> Result<(), StageError> {
    durable::tag(
        "store.remove_file",
        DurableWriteClass::Authoritative,
        remove_file_if_exists_inner(path),
    )
}

fn remove_file_if_exists_inner(path: &Path) -> Result<(), StageError> {
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    dir_sync(parent)?;
                }
            }
            durable::observe("store.remove_file", DurableWriteClass::Authoritative)
                .map_err(|error| io_error("remove file", error))?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("remove file", error)),
    }
}

/// Remove a directory tree if it exists.
pub fn remove_dir_all_if_exists(path: &Path) -> Result<(), StageError> {
    durable::tag(
        "store.remove_dir_all",
        DurableWriteClass::Authoritative,
        remove_dir_all_if_exists_inner(path),
    )
}

fn remove_dir_all_if_exists_inner(path: &Path) -> Result<(), StageError> {
    match fs::remove_dir_all(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    dir_sync(parent)?;
                }
            }
            durable::observe("store.remove_dir_all", DurableWriteClass::Authoritative)
                .map_err(|error| io_error("remove directory tree", error))?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("remove directory tree", error)),
    }
}

fn temp_suffix() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{nanos}-{seq}")
}

/// Atomically rename a file within the same directory tree without touching parent modes.
pub fn rename_file(from: &Path, to: &Path) -> Result<(), StageError> {
    durable::tag(
        "store.rename_file",
        DurableWriteClass::Authoritative,
        rename_file_inner(from, to),
    )
}

fn rename_file_inner(from: &Path, to: &Path) -> Result<(), StageError> {
    fs::rename(from, to).map_err(|error| io_error("rename file", error))?;
    if let Some(parent) = to.parent() {
        if !parent.as_os_str().is_empty() {
            dir_sync(parent)?;
        }
    }
    durable::observe("store.rename_file", DurableWriteClass::Authoritative)
        .map_err(|error| io_error("rename file", error))?;
    Ok(())
}

/// Truncate an existing file to an exact byte length and sync it.
pub fn truncate_file(path: &Path, len: u64) -> Result<(), StageError> {
    durable::tag(
        "store.truncate_file",
        DurableWriteClass::Authoritative,
        truncate_file_inner(path, len),
    )
}

fn truncate_file_inner(path: &Path, len: u64) -> Result<(), StageError> {
    crate::test_io::record_open();
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| io_error("open file for truncate", error))?;
    file.set_len(len)
        .map_err(|error| io_error("truncate file", error))?;
    file.sync_all()
        .map_err(|error| io_error("sync truncated file", error))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            dir_sync(parent)?;
        }
    }
    durable::observe("store.truncate_file", DurableWriteClass::Authoritative)
        .map_err(|error| io_error("truncate file", error))?;
    Ok(())
}

pub type LockGuard = nix::fcntl::Flock<File>;

/// Acquire an exclusive advisory lock on `path`, creating a private lock file if needed.
pub fn lock_exclusive(path: &Path) -> Result<LockGuard, StageError> {
    durable::tag(
        "store.lock_exclusive",
        DurableWriteClass::Authoritative,
        lock_exclusive_inner(path),
    )
}

fn lock_exclusive_inner(path: &Path) -> Result<LockGuard, StageError> {
    let file = open_lock_file(path)?;
    let lock = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusive)
        .map_err(|(_, error)| io_error("acquire exclusive lock", std::io::Error::from(error)))?;
    durable::observe("store.lock_exclusive", DurableWriteClass::Authoritative)
        .map_err(|error| io_error("acquire exclusive lock", error))?;
    Ok(lock)
}

/// Try to acquire an exclusive advisory lock without blocking; returns None when held elsewhere.
pub fn try_lock_exclusive(path: &Path) -> Result<Option<LockGuard>, StageError> {
    durable::tag(
        "store.try_lock_exclusive",
        DurableWriteClass::Authoritative,
        try_lock_exclusive_inner(path),
    )
}

fn try_lock_exclusive_inner(path: &Path) -> Result<Option<LockGuard>, StageError> {
    let file = open_lock_file(path)?;
    match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock) {
        Ok(lock) => {
            durable::observe("store.try_lock_exclusive", DurableWriteClass::Authoritative)
                .map_err(|error| io_error("try exclusive lock", error))?;
            Ok(Some(lock))
        }
        Err((_file, nix::errno::Errno::EAGAIN)) => Ok(None),
        Err((_file, error)) => Err(io_error("try exclusive lock", std::io::Error::from(error))),
    }
}

/// Acquire a shared advisory lock on `path`, creating a private lock file if needed.
pub fn lock_shared(path: &Path) -> Result<LockGuard, StageError> {
    durable::tag(
        "store.lock_shared",
        DurableWriteClass::Authoritative,
        lock_shared_inner(path),
    )
}

fn lock_shared_inner(path: &Path) -> Result<LockGuard, StageError> {
    let file = open_lock_file(path)?;
    let lock = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockShared)
        .map_err(|(_, error)| io_error("acquire shared lock", std::io::Error::from(error)))?;
    durable::observe("store.lock_shared", DurableWriteClass::Authoritative)
        .map_err(|error| io_error("acquire shared lock", error))?;
    Ok(lock)
}

fn open_lock_file(path: &Path) -> Result<File, StageError> {
    durable::tag(
        "store.open_lock_file",
        DurableWriteClass::Authoritative,
        open_lock_file_inner(path),
    )
}

fn ensure_checked_private_dir_tree(path: &Path, expected_uid: u32) -> Result<(), StageError> {
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&current) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(current.clone());
                match current.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => {
                        current = parent.to_path_buf();
                    }
                    _ => break,
                }
            }
            Err(error) => return Err(io_error("stat private directory", error)),
        }
    }
    for dir in missing.into_iter().rev() {
        create_private_dir_checked(&dir, expected_uid)?;
    }
    create_private_dir_checked(path, expected_uid)
}

fn open_lock_file_inner(path: &Path) -> Result<File, StageError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let expected_uid = crate::unix::current_uid()?;
    ensure_checked_private_dir_tree(parent, expected_uid)?;
    let file_name = path
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            io_error(
                "open lock file",
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("lock path '{}' has no file name", path.display()),
                ),
            )
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        let mut parent_options = OpenOptions::new();
        parent_options.read(true).custom_flags(
            nix::fcntl::OFlag::O_DIRECTORY.bits()
                | nix::fcntl::OFlag::O_NOFOLLOW.bits()
                | nix::fcntl::OFlag::O_CLOEXEC.bits(),
        );
        let parent_file = parent_options
            .open(parent)
            .map_err(|error| io_error("open lock parent directory", error))?;
        let parent_metadata = parent_file
            .metadata()
            .map_err(|error| io_error("fstat lock parent directory", error))?;
        let parent_mode = parent_metadata.permissions().mode() & 0o777;
        if !parent_metadata.file_type().is_dir()
            || parent_metadata.uid() != expected_uid
            || parent_mode != 0o700
        {
            return Err(io_error(
                "verify lock parent directory ownership/mode",
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "lock parent '{}' must be a 0700 directory owned by uid {expected_uid} (found mode {parent_mode:04o} uid {})",
                        parent.display(),
                        parent_metadata.uid()
                    ),
                ),
            ));
        }

        let no_create = nix::fcntl::OFlag::O_RDWR
            | nix::fcntl::OFlag::O_CLOEXEC
            | nix::fcntl::OFlag::O_NOFOLLOW;
        crate::test_io::record_open();
        let (file, existed) = match nix::fcntl::openat(
            &parent_file,
            file_name,
            no_create,
            nix::sys::stat::Mode::empty(),
        ) {
            Ok(fd) => (File::from(fd), true),
            Err(nix::errno::Errno::ENOENT) => {
                let create_flags =
                    no_create | nix::fcntl::OFlag::O_CREAT | nix::fcntl::OFlag::O_EXCL;
                match nix::fcntl::openat(
                    &parent_file,
                    file_name,
                    create_flags,
                    nix::sys::stat::Mode::from_bits_truncate(0o600),
                ) {
                    Ok(fd) => (File::from(fd), false),
                    Err(nix::errno::Errno::EEXIST) => {
                        let fd = nix::fcntl::openat(
                            &parent_file,
                            file_name,
                            no_create,
                            nix::sys::stat::Mode::empty(),
                        )
                        .map_err(|error| io_error("open lock file", std::io::Error::from(error)))?;
                        (File::from(fd), true)
                    }
                    Err(error) => {
                        return Err(io_error("create lock file", std::io::Error::from(error)))
                    }
                }
            }
            Err(error) => return Err(io_error("open lock file", std::io::Error::from(error))),
        };
        let metadata = file
            .metadata()
            .map_err(|error| io_error("fstat lock file", error))?;
        let mode = metadata.permissions().mode() & 0o777;
        if !metadata.file_type().is_file() || metadata.uid() != expected_uid || mode != 0o600 {
            return Err(io_error(
                "verify lock file ownership/mode",
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "lock file '{}' must be a regular 0600 file owned by uid {expected_uid} (found mode {mode:04o} uid {})",
                        path.display(),
                        metadata.uid()
                    ),
                ),
            ));
        }
        if !existed {
            durable::observe("store.open_lock_file", DurableWriteClass::Authoritative)
                .map_err(|error| io_error("open lock file", error))?;
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = (file_name, expected_uid);
        Err(StageError::new(
            ErrorCode::CapabilityModeUnavailable,
            Phase::Preflight,
            "lock file operations require a Unix host",
        ))
    }
}

/// Functions in this module that own durable writes and emit exactly one observation per write.
#[doc(hidden)]
pub const DURABLE_PRIMITIVES: &[&str] = &[
    "ensure_private_dir_inner",
    "create_private_dir_checked_inner",
    "write_atomic_private_inner",
    "write_atomic_user_inner",
    "write_atomic_user_with_mode_inner",
    "append_bytes_private_inner",
    "sync_file_inner",
    "remove_file_if_exists_inner",
    "remove_dir_all_if_exists_inner",
    "rename_file_inner",
    "truncate_file_inner",
    "lock_exclusive_inner",
    "try_lock_exclusive_inner",
    "lock_shared_inner",
    "open_lock_file_inner",
];
