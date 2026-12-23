#![allow(clippy::result_large_err)]
//! Centralized durable filesystem primitives.
//!
//! Production crates must route state, journal, event and evidence mutations through these
//! helpers so permissions, fsync ordering and fault-injection boundaries stay consistent.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::error::{ErrorCode, Phase, StageError};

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
fn set_mode(file: &File, mode: u32) -> Result<(), StageError> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|error| io_error("set file permissions", error))
}

#[cfg(not(unix))]
fn set_mode(_file: &File, _mode: u32) -> Result<(), StageError> {
    Ok(())
}

/// Create a directory tree with an explicit final mode (0700 for private runtime/state roots).
pub fn ensure_dir(path: &Path, mode: u32) -> Result<(), StageError> {
    fs::create_dir_all(path).map_err(|error| io_error("create directory", error))?;
    let file = File::open(path).map_err(|error| io_error("open directory", error))?;
    set_mode(&file, mode)?;
    if let Some(parent) = path.parent() {
        if parent.as_os_str().is_empty() {
            return Ok(());
        }
        if parent.exists() {
            dir_sync(parent)?;
        }
    }
    Ok(())
}

/// Set explicit permissions on an existing file or directory.
pub fn set_permissions(path: &Path, mode: u32) -> Result<(), StageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| io_error("set permissions", error))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Atomically replace `path` with `bytes` using temp file + fsync + rename + directory sync.
/// The final file has `mode` (e.g. 0600) and parent directories are created private.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_dir(parent, 0o700)?;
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
        let mut file = options
            .open(&tmp)
            .map_err(|error| io_error("create atomic temp file", error))?;
        file.write_all(bytes)
            .map_err(|error| io_error("write atomic temp file", error))?;
        file.sync_all()
            .map_err(|error| io_error("sync atomic temp file", error))?;
        set_mode(&file, mode)?;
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
    dir_sync(parent)?;
    Ok(())
}

/// Append bytes to a private append-only file (created 0600 on Unix) without an extra fsync.
pub fn append_bytes(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_dir(parent, 0o700)?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options
        .open(path)
        .map_err(|error| io_error("open append file", error))?;
    set_mode(&file, mode)?;
    file.write_all(bytes)
        .map_err(|error| io_error("append file", error))?;
    Ok(())
}

/// Truncate and rewrite a file atomically.
pub fn write_atomic_text(path: &Path, text: &str, mode: u32) -> Result<(), StageError> {
    write_atomic(path, text.as_bytes(), mode)
}

/// Sync a file and its parent directory after external appends.
pub fn sync_file(path: &Path) -> Result<(), StageError> {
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
    Ok(())
}

/// Remove a file if it exists.
pub fn remove_file_if_exists(path: &Path) -> Result<(), StageError> {
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    dir_sync(parent)?;
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("remove file", error)),
    }
}

/// Remove a directory tree if it exists.
pub fn remove_dir_all_if_exists(path: &Path) -> Result<(), StageError> {
    match fs::remove_dir_all(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    dir_sync(parent)?;
                }
            }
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

/// Atomically rename a file within the same directory tree.
pub fn rename_file(from: &Path, to: &Path) -> Result<(), StageError> {
    if let Some(parent) = to.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir(parent, 0o700)?;
        }
    }
    fs::rename(from, to).map_err(|error| io_error("rename file", error))?;
    if let Some(parent) = to.parent() {
        if !parent.as_os_str().is_empty() {
            dir_sync(parent)?;
        }
    }
    Ok(())
}

/// Truncate an existing file to an exact byte length and sync it.
pub fn truncate_file(path: &Path, len: u64) -> Result<(), StageError> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| io_error("open file for truncate", error))?;
    file.set_len(len)
        .map_err(|error| io_error("truncate file", error))?;
    file.sync_all()
        .map_err(|error| io_error("sync truncated file", error))?;
    Ok(())
}

/// Acquire an exclusive advisory lock on `path`, creating a private lock file if needed.
pub fn lock_exclusive(path: &Path) -> Result<nix::fcntl::Flock<File>, StageError> {
    let file = open_lock_file(path)?;
    nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusive)
        .map_err(|(_, error)| io_error("acquire exclusive lock", std::io::Error::from(error)))
}

/// Acquire a shared advisory lock on `path`, creating a private lock file if needed.
pub fn lock_shared(path: &Path) -> Result<nix::fcntl::Flock<File>, StageError> {
    let file = open_lock_file(path)?;
    nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockShared)
        .map_err(|(_, error)| io_error("acquire shared lock", std::io::Error::from(error)))
}

fn open_lock_file(path: &Path) -> Result<File, StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_dir(parent, 0o700)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(path)
        .map_err(|error| io_error("open lock file", error))?;
    set_mode(&file, 0o600)?;
    Ok(file)
}
