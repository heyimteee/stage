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

/// Atomically replace a private state file with streaming bytes written by `write`.
pub fn write_atomic_private_stream<F>(path: &Path, mode: u32, write: F) -> Result<u64, StageError>
where
    F: FnOnce(&mut File) -> Result<(), StageError>,
{
    durable::tag(
        "store.write_atomic_private_stream",
        DurableWriteClass::Authoritative,
        write_atomic_private_stream_inner(path, mode, write),
    )
}

fn write_atomic_private_stream_inner<F>(path: &Path, mode: u32, write: F) -> Result<u64, StageError>
where
    F: FnOnce(&mut File) -> Result<(), StageError>,
{
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("file"));
    let tmp = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        temp_suffix()
    ));
    let mut file = {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        crate::test_io::record_open();
        options
            .open(&tmp)
            .map_err(|error| io_error("create private stream temp file", error))?
    };
    let write_result = write(&mut file);
    let finish = (|| -> Result<u64, StageError> {
        write_result?;
        file.sync_all()
            .map_err(|error| io_error("sync private stream temp file", error))?;
        set_file_mode(&file, mode)?;
        let len = file
            .metadata()
            .map_err(|error| io_error("stat private stream temp file", error))?
            .len();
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
            "store.write_atomic_private_stream",
            DurableWriteClass::Authoritative,
        )
        .map_err(|error| io_error("write atomic private stream", error))?;
        Ok(len)
    })();
    if finish.is_err() {
        if let Err(cleanup_error) = fs::remove_file(&tmp) {
            eprintln!(
                "stage-platform: cleanup private stream temp {}: {cleanup_error}",
                tmp.display()
            );
        }
    }
    finish
}

/// Atomically replace a user-requested output file with streaming bytes written by `write`.
pub fn write_atomic_user_stream<F>(path: &Path, write: F) -> Result<u64, StageError>
where
    F: FnOnce(&mut File) -> Result<(), StageError>,
{
    durable::tag(
        "store.write_atomic_user_stream",
        DurableWriteClass::Authoritative,
        write_atomic_user_stream_inner(path, write),
    )
}

fn write_atomic_user_stream_inner<F>(path: &Path, write: F) -> Result<u64, StageError>
where
    F: FnOnce(&mut File) -> Result<(), StageError>,
{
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
    let mut file = {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        crate::test_io::record_open();
        options
            .open(&tmp)
            .map_err(|error| io_error("create output temp file", error))?
    };
    let write_result = write(&mut file);
    let finish = (|| -> Result<u64, StageError> {
        write_result?;
        file.sync_all()
            .map_err(|error| io_error("sync output temp file", error))?;
        set_file_mode(&file, 0o600)?;
        let len = file
            .metadata()
            .map_err(|error| io_error("stat output temp file", error))?
            .len();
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
            "store.write_atomic_user_stream",
            DurableWriteClass::Authoritative,
        )
        .map_err(|error| io_error("write atomic user stream", error))?;
        Ok(len)
    })();
    if finish.is_err() {
        if let Err(cleanup_error) = fs::remove_file(&tmp) {
            eprintln!(
                "stage-platform: cleanup user output temp {}: {cleanup_error}",
                tmp.display()
            );
        }
    }
    finish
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

/// Restore private writable modes on a read-only tree (sealed evidence bundles).
pub fn make_tree_writable(path: &Path) -> Result<(), StageError> {
    durable::tag(
        "store.make_tree_writable",
        DurableWriteClass::Authoritative,
        make_tree_writable_inner(path),
    )
}

fn make_tree_writable_inner(path: &Path) -> Result<(), StageError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_error("stat tree path", error)),
    };
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    let mut changed = false;
    let mut stack = vec![path.to_path_buf()];
    while let Some(current) = stack.pop() {
        let metadata =
            fs::symlink_metadata(&current).map_err(|error| io_error("stat tree path", error))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o700 != 0o700 {
                    fs::set_permissions(&current, fs::Permissions::from_mode(0o700))
                        .map_err(|error| io_error("make directory writable", error))?;
                    changed = true;
                }
            }
            let entries =
                fs::read_dir(&current).map_err(|error| io_error("read tree directory", error))?;
            for entry in entries {
                let entry = entry.map_err(|error| io_error("read tree entry", error))?;
                stack.push(entry.path());
            }
        } else if metadata.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o600 != 0o600 {
                    fs::set_permissions(&current, fs::Permissions::from_mode(0o600))
                        .map_err(|error| io_error("make file writable", error))?;
                    changed = true;
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        changed = true;
    }
    if changed {
        durable::observe("store.make_tree_writable", DurableWriteClass::Authoritative)
            .map_err(|error| io_error("make tree writable", error))?;
    }
    Ok(())
}

/// Seal a tree read-only (0500 directories / 0400 files) after publishing evidence.
pub fn set_tree_read_only(path: &Path) -> Result<(), StageError> {
    durable::tag(
        "store.set_tree_read_only",
        DurableWriteClass::Authoritative,
        set_tree_read_only_inner(path),
    )
}

fn set_tree_read_only_inner(path: &Path) -> Result<(), StageError> {
    let mut stack = vec![path.to_path_buf()];
    while let Some(current) = stack.pop() {
        let metadata =
            fs::symlink_metadata(&current).map_err(|error| io_error("stat sealed path", error))?;
        if metadata.file_type().is_symlink() {
            return Err(io_error(
                "seal tree",
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("sealed tree contains symlink {}", current.display()),
                ),
            ));
        }
        if metadata.is_dir() {
            let entries =
                fs::read_dir(&current).map_err(|error| io_error("read sealed tree", error))?;
            for entry in entries {
                let entry = entry.map_err(|error| io_error("read sealed entry", error))?;
                stack.push(entry.path());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if metadata.is_dir() { 0o500 } else { 0o400 };
            fs::set_permissions(&current, fs::Permissions::from_mode(mode))
                .map_err(|error| io_error("seal tree permissions", error))?;
        }
        #[cfg(not(unix))]
        {
            let mut permissions = metadata.permissions();
            permissions.set_readonly(true);
            fs::set_permissions(&current, permissions)
                .map_err(|error| io_error("seal tree permissions", error))?;
        }
    }
    durable::observe("store.set_tree_read_only", DurableWriteClass::Authoritative)
        .map_err(|error| io_error("seal tree", error))?;
    Ok(())
}

/// Remove a directory tree if it exists, making sealed read-only trees writable first.
pub fn remove_dir_all_if_exists(path: &Path) -> Result<(), StageError> {
    durable::tag(
        "store.remove_dir_all",
        DurableWriteClass::Authoritative,
        remove_dir_all_if_exists_inner(path),
    )
}

fn remove_dir_all_if_exists_inner(path: &Path) -> Result<(), StageError> {
    if path.exists() {
        make_tree_writable(path)?;
    }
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

fn open_lock_file_inner(path: &Path) -> Result<File, StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;
    let existed = path.exists();
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    crate::test_io::record_open();
    let context = format!("open lock file {}", path.display());
    let file = options
        .open(path)
        .map_err(|error| io_error(&context, error))?;
    if !existed {
        durable::observe("store.open_lock_file", DurableWriteClass::Authoritative)
            .map_err(|error| io_error(&context, error))?;
    }
    Ok(file)
}

/// Single workspace durable-primitive allowlist. Every `(path, function)` listed here owns a
/// durable write (or durable permission/mode transition) and calls the durable observation seam
/// exactly once. `stage-policy` derives its allowlist from this one list instead of per-crate copies.
#[doc(hidden)]
pub const DURABLE_PRIMITIVES: &[(&str, &str)] = &[
    (
        "crates/stage-platform/src/store.rs",
        "ensure_private_dir_inner",
    ),
    (
        "crates/stage-platform/src/store.rs",
        "write_atomic_private_inner",
    ),
    (
        "crates/stage-platform/src/store.rs",
        "write_atomic_private_stream_inner",
    ),
    (
        "crates/stage-platform/src/store.rs",
        "write_atomic_user_inner",
    ),
    (
        "crates/stage-platform/src/store.rs",
        "write_atomic_user_stream_inner",
    ),
    (
        "crates/stage-platform/src/store.rs",
        "append_bytes_private_inner",
    ),
    ("crates/stage-platform/src/store.rs", "sync_file_inner"),
    (
        "crates/stage-platform/src/store.rs",
        "remove_file_if_exists_inner",
    ),
    (
        "crates/stage-platform/src/store.rs",
        "make_tree_writable_inner",
    ),
    (
        "crates/stage-platform/src/store.rs",
        "set_tree_read_only_inner",
    ),
    (
        "crates/stage-platform/src/store.rs",
        "remove_dir_all_if_exists_inner",
    ),
    ("crates/stage-platform/src/store.rs", "rename_file_inner"),
    ("crates/stage-platform/src/store.rs", "truncate_file_inner"),
    ("crates/stage-platform/src/store.rs", "lock_exclusive_inner"),
    (
        "crates/stage-platform/src/store.rs",
        "try_lock_exclusive_inner",
    ),
    ("crates/stage-platform/src/store.rs", "lock_shared_inner"),
    ("crates/stage-platform/src/store.rs", "open_lock_file_inner"),
    (
        "crates/stage-platform/src/unix.rs",
        "set_file_permissions_inner",
    ),
    ("crates/stage-core/src/evidence_v2.rs", "ensure_dir_inner"),
    ("crates/stage-core/src/evidence_v2.rs", "write_atomic_inner"),
    ("crates/stage-core/src/evidence_v2.rs", "flush_events_inner"),
    ("crates/stage-core/src/evidence_v2.rs", "seal_inner"),
    (
        "crates/stage-core/src/evidence_v2.rs",
        "mark_read_only_tree_inner",
    ),
    (
        "crates/stage-core/src/evidence_v2.rs",
        "recover_one_staging_inner",
    ),
    (
        "crates/stage-engine/src/journal.rs",
        "repair_journal_tail_inner",
    ),
    (
        "crates/stage-engine/src/journal.rs",
        "ensure_journal_generation_unlocked",
    ),
    (
        "crates/stage-engine/src/journal.rs",
        "append_synced_unlocked",
    ),
    ("crates/stage-engine/src/journal.rs", "append"),
    ("crates/stage-engine/src/journal.rs", "sync"),
    (
        "crates/stage-engine/src/journal.rs",
        "compact_loaded_unlocked",
    ),
    (
        "crates/stage-engine/src/journal.rs",
        "materialize_from_journal",
    ),
    ("crates/stage-engine/src/journal.rs", "write_map"),
    (
        "crates/stage-engine/src/locks.rs",
        "open_private_file_inner",
    ),
    (
        "crates/stage-engine/src/locks.rs",
        "write_holder_atomic_inner",
    ),
    (
        "crates/stage-engine/src/locks.rs",
        "remove_file_if_present_inner",
    ),
    (
        "crates/stage-engine/src/locks.rs",
        "write_lock_holder_inner",
    ),
    ("crates/stage-engine/src/locks.rs", "clear_lock_file_inner"),
    (
        "crates/stage-engine/src/supervisor.rs",
        "repair_ledger_tail_inner",
    ),
    ("crates/stage-engine/src/supervisor.rs", "append_inner"),
    (
        "crates/stage-engine/src/supervisor.rs",
        "stop_live_with_records",
    ),
    (
        "crates/stage-engine/src/supervisor.rs",
        "create_output_inner",
    ),
    (
        "crates/stage-engine/src/supervisor.rs",
        "write_output_inner",
    ),
    ("crates/stage-engine/src/state.rs", "save_inner"),
];
