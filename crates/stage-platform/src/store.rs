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

fn private_dir_violation(
    path: &Path,
    component: &Path,
    violation: impl Into<String>,
) -> StageError {
    let violation = violation.into();
    let message = if path == component {
        format!(
            "private directory '{}' rejected: {violation}",
            path.display()
        )
    } else {
        format!(
            "private directory '{}' rejected at '{}': {violation}",
            path.display(),
            component.display()
        )
    };
    StageError::new(ErrorCode::HostIoError, Phase::Preflight, message)
}

fn private_dir_io(
    path: &Path,
    component: &Path,
    action: &str,
    error: std::io::Error,
) -> StageError {
    StageError::new(
        ErrorCode::HostIoError,
        Phase::Report,
        format!(
            "private directory '{}' at '{}': {action}: {error}",
            path.display(),
            component.display()
        ),
    )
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

/// Re-validate an existing private directory and its full ancestor chain without creating,
/// chmodding or observing anything. Used immediately before security-sensitive binds/writes.
pub fn verify_private_dir(path: &Path) -> Result<(), StageError> {
    walk_private_dir(
        path,
        DurableWriteClass::Authoritative,
        false,
        FinalCheck::Owner(None),
    )
}

#[cfg(unix)]
fn private_dir_decision(owner_uid: u32, mode: u32, euid: u32) -> Result<(), String> {
    let mode = mode & 0o7777;
    if owner_uid != euid {
        return Err(format!(
            "is owned by uid {owner_uid} but expected euid {euid}"
        ));
    }
    if mode & 0o077 != 0 {
        return Err(format!(
            "has group/other permission bits (mode {mode:04o}); expected 0700"
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn ancestor_decision(owner_uid: u32, mode: u32, euid: u32) -> Result<(), String> {
    let mode = mode & 0o7777;
    if owner_uid != euid && owner_uid != 0 {
        return Err(format!(
            "is owned by uid {owner_uid}, not euid {euid} or root"
        ));
    }
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(format!(
            "has group/other write permission bits without sticky protection (mode {mode:04o})"
        ));
    }
    Ok(())
}

/// Pure decision for a private root: owned by euid and no group/other permission bits.
pub fn private_dir_allowed(owner_uid: u32, mode: u32, euid: u32) -> bool {
    private_dir_decision(owner_uid, mode, euid).is_ok()
}

/// Pure decision for an ancestor: owned by root or euid, and group/other-writable only when sticky.
pub fn private_ancestor_allowed(owner_uid: u32, mode: u32, euid: u32) -> bool {
    ancestor_decision(owner_uid, mode, euid).is_ok()
}

#[cfg(unix)]
fn validate_private_dir(
    input: &Path,
    component: &Path,
    metadata: &fs::Metadata,
    euid: u32,
) -> Result<(), StageError> {
    use std::os::unix::fs::MetadataExt;
    if metadata.file_type().is_symlink() {
        return Err(private_dir_violation(
            input,
            component,
            "is a symlink (symlinks are never followed)",
        ));
    }
    if !metadata.file_type().is_dir() {
        return Err(private_dir_violation(
            input,
            component,
            "is not a directory",
        ));
    }
    private_dir_decision(metadata.uid(), metadata.mode(), euid)
        .map_err(|violation| private_dir_violation(input, component, violation))
}

/// The ancestor invariant: every ancestor of a private root must be owned by root or euid and
/// must not be group/other-writable unless sticky. Then no other user can swap a component, so
/// later path-based writes and binds are safe. Existing ancestors are never chmodded.
#[cfg(unix)]
fn validate_private_ancestor(
    input: &Path,
    component: &Path,
    metadata: &fs::Metadata,
    euid: u32,
) -> Result<(), StageError> {
    use std::os::unix::fs::MetadataExt;
    if metadata.file_type().is_symlink() {
        return Err(private_dir_violation(
            input,
            component,
            "is a symlink (symlinks are never followed)",
        ));
    }
    if !metadata.file_type().is_dir() {
        return Err(private_dir_violation(
            input,
            component,
            "is not a directory",
        ));
    }
    ancestor_decision(metadata.uid(), metadata.mode(), euid)
        .map_err(|violation| private_dir_violation(input, component, violation))
}

#[cfg(unix)]
fn open_existing_component(
    dir: &File,
    name: &std::ffi::OsStr,
    input: &Path,
    component: &Path,
) -> Result<Option<File>, StageError> {
    use nix::fcntl::OFlag;
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    match nix::fcntl::openat(dir, name, flags, nix::sys::stat::Mode::empty()) {
        Ok(fd) => Ok(Some(File::from(fd))),
        Err(nix::errno::Errno::ENOENT) => Ok(None),
        Err(error) => Err(open_component_error(dir, name, input, component, error)),
    }
}

#[cfg(unix)]
fn open_component_error(
    dir: &File,
    name: &std::ffi::OsStr,
    input: &Path,
    component: &Path,
    error: nix::errno::Errno,
) -> StageError {
    use nix::fcntl::AtFlags;
    use nix::sys::stat::{fstatat, SFlag};
    let is_symlink = error == nix::errno::Errno::ELOOP
        || (error == nix::errno::Errno::ENOTDIR
            && fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW)
                .is_ok_and(|stat| stat.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFLNK.bits()));
    if is_symlink {
        private_dir_violation(
            input,
            component,
            "is a symlink (symlinks are never followed)",
        )
    } else if error == nix::errno::Errno::ENOTDIR {
        private_dir_violation(input, component, "is not a directory")
    } else {
        private_dir_io(
            input,
            component,
            "open directory",
            std::io::Error::from(error),
        )
    }
}

#[cfg(unix)]
fn ensure_private_dir_inner(path: &Path, class: DurableWriteClass) -> Result<(), StageError> {
    walk_private_dir(path, class, true, FinalCheck::Owner(None))
}

/// How the last component of a walk is judged.
#[cfg(unix)]
#[derive(Clone, Copy)]
enum FinalCheck {
    /// A private 0700 directory owned by this uid (default: the effective uid).
    Owner(Option<u32>),
    /// Only the ancestor invariant: the path is the parent of something about to be created.
    Ancestor,
}

#[cfg(unix)]
fn walk_private_dir(
    path: &Path,
    class: DurableWriteClass,
    create_missing: bool,
    final_check: FinalCheck,
) -> Result<(), StageError> {
    use nix::fcntl::OFlag;
    use nix::sys::stat::{mkdirat, Mode};
    use std::ffi::OsString;
    use std::path::Component;

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| private_dir_io(path, path, "resolve current directory", error))?
            .join(path)
    };
    // macOS keeps `/var`, `/tmp` and `/etc` as root-owned symlinks into `/private`: resolve
    // exactly those trusted ancestor symlinks, then walk the real path with no-follow opens.
    let absolute = resolve_trusted_ancestor_symlinks(&absolute, &lstat_entry)
        .map_err(|violation| private_dir_violation(path, path, violation))?;
    let mut names: Vec<OsString> = Vec::new();
    let mut prefixes: Vec<PathBuf> = Vec::new();
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::RootDir => current.push(Path::new("/")),
            Component::Normal(name) => {
                current.push(name);
                names.push(name.to_os_string());
                prefixes.push(current.clone());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(private_dir_violation(path, path, "contains '..' component"))
            }
            _ => {
                return Err(private_dir_violation(
                    path,
                    path,
                    "contains an unsupported path prefix",
                ))
            }
        }
    }
    if names.is_empty() {
        return Err(private_dir_violation(
            path,
            path,
            "filesystem root is not a private directory",
        ));
    }
    let euid = nix::unistd::geteuid().as_raw();
    let root_path = Path::new("/");
    let root_fd = nix::fcntl::open(
        root_path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        private_dir_io(
            path,
            root_path,
            "open filesystem root",
            std::io::Error::from(error),
        )
    })?;
    let mut dir = File::from(root_fd);
    let root_meta = dir
        .metadata()
        .map_err(|error| private_dir_io(path, root_path, "stat filesystem root", error))?;
    validate_private_ancestor(path, root_path, &root_meta, euid)?;

    let mut created_any = false;
    for (index, name) in names.iter().enumerate() {
        let component = &prefixes[index];
        let is_final = index + 1 == names.len();
        let (child, created) =
            match open_existing_component(&dir, name.as_os_str(), path, component)? {
                Some(child) => (child, false),
                None if !create_missing => {
                    return Err(private_dir_violation(path, component, "does not exist"))
                }
                None => {
                    let created =
                        match mkdirat(&dir, name.as_os_str(), Mode::from_bits_truncate(0o700)) {
                            Ok(()) => true,
                            Err(nix::errno::Errno::EEXIST) => false,
                            Err(mkdir_error) => {
                                return Err(private_dir_io(
                                    path,
                                    component,
                                    "create directory",
                                    std::io::Error::from(mkdir_error),
                                ))
                            }
                        };
                    let Some(child) =
                        open_existing_component(&dir, name.as_os_str(), path, component)?
                    else {
                        return Err(private_dir_io(
                            path,
                            component,
                            "open created directory",
                            std::io::Error::from_raw_os_error(nix::libc::ENOENT),
                        ));
                    };
                    (child, created)
                }
            };
        if created {
            nix::sys::stat::fchmod(&child, Mode::from_bits_truncate(0o700)).map_err(|error| {
                private_dir_io(
                    path,
                    component,
                    "set private directory mode",
                    std::io::Error::from(error),
                )
            })?;
            created_any = true;
        }
        let metadata = child
            .metadata()
            .map_err(|error| private_dir_io(path, component, "stat directory", error))?;
        if created || (is_final && !matches!(final_check, FinalCheck::Ancestor)) {
            let owner = match final_check {
                FinalCheck::Owner(Some(uid)) => uid,
                _ => euid,
            };
            validate_private_dir(path, component, &metadata, owner)?;
        } else {
            validate_private_ancestor(path, component, &metadata, euid)?;
        }
        dir = child;
    }
    if created_any {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                dir_sync(parent)?;
            }
        }
        durable::observe("store.ensure_private_dir", class)
            .map_err(|error| io_error("ensure private directory", error))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_dir_inner(path: &Path, class: DurableWriteClass) -> Result<(), StageError> {
    if path.exists() {
        if !path.is_dir() {
            return Err(private_dir_violation(
                path,
                path,
                "exists and is not a directory",
            ));
        }
        return Ok(());
    }
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut current = path.to_path_buf();
    while !current.exists() {
        missing.push(current.clone());
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => current = parent.to_path_buf(),
            _ => break,
        }
    }
    for dir in missing.into_iter().rev() {
        match create_private_dir(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(private_dir_io(path, &dir, "create directory", error)),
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
///
/// This is for SHARED directories: losing the create race to another process that made the same
/// directory is fine, so an existing directory (or the EEXIST winner) is validated and ADOPTED.
/// Callers that need a directory nobody else created must use
/// `secure_fs::create_fresh_private_dir`, which is exclusive and never adopts.
pub fn create_private_dir_checked(path: &Path, expected_uid: u32) -> Result<(), StageError> {
    durable::tag(
        "store.create_private_dir_checked",
        DurableWriteClass::Authoritative,
        create_private_dir_checked_inner(path, expected_uid, create_private_dir),
    )
}

/// Validate an existing path through file descriptors: no-follow open of every component,
/// fstat owner + private mode on the final directory, and the ancestor invariant on every
/// ancestor. Never chmods.
fn verify_checked_dir(path: &Path, expected_uid: u32) -> Result<(), StageError> {
    #[cfg(unix)]
    {
        walk_private_dir(
            path,
            DurableWriteClass::Authoritative,
            false,
            FinalCheck::Owner(Some(expected_uid)),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = expected_uid;
        if path.is_dir() {
            Ok(())
        } else {
            Err(private_dir_violation(path, path, "is not a directory"))
        }
    }
}

/// Create `name` EXCLUSIVELY under the already-verified `parent` fd (mode 0700, no adoption).
/// Returns `false` when anything already exists at the name; the caller refuses.
#[cfg(unix)]
pub fn create_private_dir_exclusive_at(
    parent: &std::os::fd::OwnedFd,
    name: &std::ffi::OsStr,
    display: &Path,
) -> Result<bool, StageError> {
    durable::tag(
        "store.create_private_dir_exclusive_at",
        DurableWriteClass::Authoritative,
        create_private_dir_exclusive_at_inner(parent, name, display),
    )
}

#[cfg(unix)]
fn create_private_dir_exclusive_at_inner(
    parent: &std::os::fd::OwnedFd,
    name: &std::ffi::OsStr,
    display: &Path,
) -> Result<bool, StageError> {
    use nix::sys::stat::{mkdirat, Mode};
    match mkdirat(parent, name, Mode::from_bits_truncate(0o700)) {
        Ok(()) => {}
        Err(nix::errno::Errno::EEXIST) => return Ok(false),
        Err(error) => {
            return Err(private_dir_io(
                display,
                display,
                "create directory",
                std::io::Error::from(error),
            ))
        }
    }
    let Some(child) =
        open_existing_component(parent_file(parent)?.as_ref(), name, display, display)?
    else {
        return Err(private_dir_io(
            display,
            display,
            "open created directory",
            std::io::Error::from_raw_os_error(nix::libc::ENOENT),
        ));
    };
    nix::sys::stat::fchmod(&child, Mode::from_bits_truncate(0o700)).map_err(|error| {
        private_dir_io(
            display,
            display,
            "set private directory mode",
            std::io::Error::from(error),
        )
    })?;
    nix::unistd::fsync(parent)
        .map_err(|error| io_error("sync directory", std::io::Error::from(error)))?;
    durable::observe(
        "store.create_private_dir_exclusive_at",
        DurableWriteClass::Authoritative,
    )
    .map_err(|error| io_error("create exclusive private directory", error))?;
    Ok(true)
}

#[cfg(unix)]
fn parent_file(parent: &std::os::fd::OwnedFd) -> Result<Box<File>, StageError> {
    parent
        .try_clone()
        .map(|fd| Box::new(File::from(fd)))
        .map_err(|error| io_error("duplicate parent directory fd", error))
}

/// Check that `parent` is a real directory whose whole chain satisfies the ancestor invariant.
pub(crate) fn verify_creatable_parent(parent: &Path) -> Result<(), StageError> {
    #[cfg(unix)]
    {
        if parent.as_os_str().is_empty() {
            return Ok(());
        }
        walk_private_dir(
            parent,
            DurableWriteClass::Authoritative,
            false,
            FinalCheck::Ancestor,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
        Ok(())
    }
}

/// `create` is the directory-creation step; tests substitute one that loses a race.
fn create_private_dir_checked_inner(
    path: &Path,
    expected_uid: u32,
    create: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<(), StageError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => verify_checked_dir(path, expected_uid),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or_else(|| {
                io_error(
                    "create checked private directory",
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent"),
                )
            })?;
            // The ancestor invariant must hold before anything is created, exactly as on the
            // existing-directory branch.
            verify_creatable_parent(parent)?;
            match create(path) {
                Ok(()) => {}
                // Another process created it after our existence check: validate what it
                // made (no-follow, owner, mode) and carry on.
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    return verify_checked_dir(path, expected_uid);
                }
                Err(error) => return Err(io_error("create private directory", error)),
            }
            let meta = std::fs::symlink_metadata(path)
                .map_err(|error| io_error("created private directory ownership", error))?;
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
            #[cfg(not(unix))]
            let _ = meta;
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

#[cfg(all(test, unix))]
mod checked_dir_race_tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    fn fixture() -> Result<(stage_test_support::ShortTempRoot, PathBuf, u32), String> {
        let root = stage_test_support::short_temp_root()?;
        let target = root.path().join("state");
        let uid = crate::unix::current_uid().map_err(|error| error.message.clone())?;
        Ok((root, target, uid))
    }

    /// The directory appears between the existence check and the create: the loser must
    /// validate it and carry on, not fail with EEXIST.
    #[test]
    fn create_losing_the_race_validates_the_winners_directory() {
        let (_root, target, uid) = fixture().unwrap();
        let result = create_private_dir_checked_inner(&target, uid, |path| {
            create_private_dir(path)?; // the winning process
            create_private_dir(path) // our own create now sees EEXIST
        });
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn create_losing_the_race_still_rejects_a_loose_winner_directory() {
        let (_root, target, uid) = fixture().unwrap();
        let result = create_private_dir_checked_inner(&target, uid, |path| {
            fs::DirBuilder::new().mode(0o755).create(path)?;
            create_private_dir(path)
        });
        assert!(result.is_err());
    }

    #[test]
    fn create_losing_the_race_rejects_a_symlink_winner() {
        let (root, target, uid) = fixture().unwrap();
        let elsewhere = root.path().join("elsewhere");
        let result = create_private_dir_checked_inner(&target, uid, |path| {
            create_private_dir(&elsewhere)?;
            std::os::unix::fs::symlink(&elsewhere, path)?;
            create_private_dir(path)
        });
        assert!(result.is_err());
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

/// Ownership and mode of a file installed into a trusted (non-private) directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedFileSpec {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// Atomically replace a root-owned installed file inside a TRUSTED, non-private directory
/// (for example `/Library/LaunchDaemons` at 0755). Unlike [`write_atomic_private`] the parent
/// need not be 0700: it must be a real directory owned by `trusted_dir_uid` (0 in production)
/// without group/other write, and every ancestor must satisfy the ancestor invariant. All
/// operations run through the verified parent fd: an exclusive `O_CREAT|O_EXCL|O_NOFOLLOW` temp
/// at 0600, write, fsync, `fchown`, `fchmod`, `renameat` over the final name (a symlink there is
/// replaced, never followed), then fsync of the directory.
pub fn write_atomic_trusted_file(
    path: &Path,
    bytes: &[u8],
    spec: TrustedFileSpec,
    trusted_dir_uid: u32,
) -> Result<(), StageError> {
    durable::tag(
        "store.write_atomic_trusted_file",
        DurableWriteClass::Authoritative,
        write_atomic_trusted_file_inner(path, bytes, spec, trusted_dir_uid),
    )
}

#[cfg(unix)]
fn open_trusted_parent(
    parent: &Path,
    trusted_dir_uid: u32,
) -> Result<std::os::fd::OwnedFd, StageError> {
    use nix::fcntl::OFlag;
    use nix::sys::stat::{fstat, Mode};
    use std::path::Component;

    if !parent.is_absolute() {
        return Err(private_dir_violation(
            parent,
            parent,
            "trusted directory path must be absolute",
        ));
    }
    let resolved = resolve_trusted_ancestor_symlinks(parent, &lstat_entry)
        .map_err(|violation| private_dir_violation(parent, parent, violation))?;
    let root_path = Path::new("/");
    let root_fd = nix::fcntl::open(
        root_path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        private_dir_io(
            parent,
            root_path,
            "open filesystem root",
            std::io::Error::from(error),
        )
    })?;
    let mut dir = File::from(root_fd);
    let mut walked = PathBuf::from("/");
    let names: Vec<_> = resolved
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(Ok(name.to_os_string())),
            Component::RootDir => None,
            _ => Some(Err(private_dir_violation(
                parent,
                parent,
                "contains a non-normal path component",
            ))),
        })
        .collect::<Result<_, _>>()?;
    let meta = dir
        .metadata()
        .map_err(|error| private_dir_io(parent, root_path, "stat filesystem root", error))?;
    validate_private_ancestor(parent, root_path, &meta, trusted_dir_uid)?;
    for (index, name) in names.iter().enumerate() {
        walked.push(name);
        let Some(child) = open_existing_component(&dir, name.as_os_str(), parent, &walked)? else {
            return Err(private_dir_violation(parent, &walked, "does not exist"));
        };
        let metadata = child
            .metadata()
            .map_err(|error| private_dir_io(parent, &walked, "stat directory", error))?;
        if index + 1 == names.len() {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != trusted_dir_uid || metadata.mode() & 0o022 != 0 {
                return Err(private_dir_violation(
                    parent,
                    &walked,
                    format!(
                        "trusted directory must be owned by uid {trusted_dir_uid} with no group/other write (uid {}, mode {:04o})",
                        metadata.uid(),
                        metadata.mode() & 0o7777
                    ),
                ));
            }
        } else {
            validate_private_ancestor(parent, &walked, &metadata, trusted_dir_uid)?;
        }
        dir = child;
    }
    let fd = std::os::fd::OwnedFd::from(dir);
    // The walk accepted the final fd by metadata; confirm it is still a directory.
    fstat(&fd).map_err(|error| io_error("stat trusted directory", error.into()))?;
    Ok(fd)
}

#[cfg(unix)]
fn write_atomic_trusted_file_inner(
    path: &Path,
    bytes: &[u8],
    spec: TrustedFileSpec,
    trusted_dir_uid: u32,
) -> Result<(), StageError> {
    use nix::fcntl::{openat, renameat, OFlag};
    use nix::sys::stat::{fchmod, Mode};
    use nix::unistd::{fchown, fsync, unlinkat, Gid, Uid, UnlinkatFlags};

    if spec.mode > 0o777 {
        return Err(io_error(
            "trusted file mode",
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("mode {:o} has special bits", spec.mode),
            ),
        ));
    }
    let mode_bits = nix::libc::mode_t::try_from(spec.mode).map_err(|_| {
        io_error(
            "trusted file mode",
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "mode out of range"),
        )
    })?;
    let parent = path.parent().ok_or_else(|| {
        io_error(
            "trusted file path",
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent"),
        )
    })?;
    let file_name = path.file_name().ok_or_else(|| {
        io_error(
            "trusted file path",
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name"),
        )
    })?;
    let dir = open_trusted_parent(parent, trusted_dir_uid)?;
    let tmp_name = format!(
        ".{}.stage-tmp-{}-{}",
        file_name.to_string_lossy(),
        std::process::id(),
        temp_suffix()
    );
    let fd = openat(
        &dir,
        tmp_name.as_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map_err(|error| io_error("create trusted temp file", error.into()))?;
    let outcome = (|| -> Result<(), StageError> {
        let mut file = File::from(fd);
        file.write_all(bytes)
            .map_err(|error| io_error("write trusted temp file", error))?;
        file.sync_all()
            .map_err(|error| io_error("sync trusted temp file", error))?;
        fchown(
            &file,
            Some(Uid::from_raw(spec.uid)),
            Some(Gid::from_raw(spec.gid)),
        )
        .map_err(|error| io_error("chown trusted temp file", error.into()))?;
        fchmod(&file, Mode::from_bits_truncate(mode_bits))
            .map_err(|error| io_error("chmod trusted temp file", error.into()))?;
        renameat(&dir, tmp_name.as_str(), &dir, file_name)
            .map_err(|error| io_error("replace trusted file atomically", error.into()))
    })();
    if let Err(error) = outcome {
        return Err(
            match unlinkat(&dir, tmp_name.as_str(), UnlinkatFlags::NoRemoveDir) {
                Ok(()) => error,
                Err(cleanup) => io_error(
                    &format!("{}; clean temp {tmp_name}", error.message),
                    cleanup.into(),
                ),
            },
        );
    }
    fsync(&dir).map_err(|error| io_error("sync trusted directory", error.into()))?;
    durable::observe(
        "store.write_atomic_trusted_file",
        DurableWriteClass::Authoritative,
    )
    .map_err(|error| io_error("write trusted file", error))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_atomic_trusted_file_inner(
    _path: &Path,
    _bytes: &[u8],
    _spec: TrustedFileSpec,
    _trusted_dir_uid: u32,
) -> Result<(), StageError> {
    Err(io_error(
        "trusted file write",
        std::io::Error::new(std::io::ErrorKind::Unsupported, "requires a Unix host"),
    ))
}

/// True when `name` is exactly a temp name [`write_atomic_trusted_file`] creates:
/// `.<final>.stage-tmp-<pid>-<nanos>-<seq>` with all three suffix fields decimal.
pub fn is_trusted_temp_name(name: &str) -> bool {
    const MARK: &str = ".stage-tmp-";
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    let Some(at) = rest.rfind(MARK) else {
        return false;
    };
    let (final_name, suffix) = (&rest[..at], &rest[at + MARK.len()..]);
    let fields: Vec<&str> = suffix.split('-').collect();
    !final_name.is_empty()
        && fields.len() == 3
        && fields
            .iter()
            .all(|field| !field.is_empty() && field.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Remove temp files a crashed [`write_atomic_trusted_file`] left in the trusted directory
/// `dir`. Only names matching [`is_trusted_temp_name`] that are regular, non-symlink files owned
/// by `file_owner_uid` are removed, through the verified directory fd. Returns the names
/// removed; a missing directory has none.
pub fn remove_stale_trusted_temps(
    dir: &Path,
    file_owner_uid: u32,
    trusted_dir_uid: u32,
) -> Result<Vec<String>, StageError> {
    durable::tag(
        "store.remove_stale_trusted_temps",
        DurableWriteClass::Authoritative,
        remove_stale_trusted_temps_inner(dir, file_owner_uid, trusted_dir_uid),
    )
}

#[cfg(unix)]
fn remove_stale_trusted_temps_inner(
    dir: &Path,
    file_owner_uid: u32,
    trusted_dir_uid: u32,
) -> Result<Vec<String>, StageError> {
    use nix::dir::Dir;
    use nix::fcntl::AtFlags;
    use nix::sys::stat::{fstatat, SFlag};
    use nix::unistd::{fsync, unlinkat, UnlinkatFlags};

    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error("stat install directory", error)),
    }
    let fd = open_trusted_parent(dir, trusted_dir_uid)?;
    let iter_fd = fd
        .try_clone()
        .map_err(|error| io_error("duplicate install directory fd", error))?;
    let mut listing =
        Dir::from_fd(iter_fd).map_err(|error| io_error("list install directory", error.into()))?;
    let mut names = Vec::new();
    for entry in listing.iter() {
        let entry =
            entry.map_err(|error| io_error("read install directory entry", error.into()))?;
        // A name that is not UTF-8 can never be one of the writer's temp names.
        let Some(name) = entry.file_name().to_str().ok() else {
            continue;
        };
        if is_trusted_temp_name(name) {
            names.push(name.to_owned());
        }
    }
    let mut removed = Vec::new();
    for name in names {
        let stat = match fstatat(&fd, name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(nix::errno::Errno::ENOENT) => continue,
            Err(error) => return Err(io_error("stat stale temp", error.into())),
        };
        let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
        if kind != SFlag::S_IFREG || stat.st_uid != file_owner_uid {
            continue;
        }
        unlinkat(&fd, name.as_str(), UnlinkatFlags::NoRemoveDir)
            .map_err(|error| io_error("remove stale temp", error.into()))?;
        removed.push(name);
    }
    if !removed.is_empty() {
        fsync(&fd).map_err(|error| io_error("sync install directory", error.into()))?;
        durable::observe(
            "store.remove_stale_trusted_temps",
            DurableWriteClass::Authoritative,
        )
        .map_err(|error| io_error("remove stale trusted temps", error))?;
    }
    Ok(removed)
}

#[cfg(not(unix))]
fn remove_stale_trusted_temps_inner(
    _dir: &Path,
    _file_owner_uid: u32,
    _trusted_dir_uid: u32,
) -> Result<Vec<String>, StageError> {
    Err(io_error(
        "stale temp cleanup",
        std::io::Error::new(std::io::ErrorKind::Unsupported, "requires a Unix host"),
    ))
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
    .map_err(|mut error| {
        let rendered = path.display().to_string();
        if !error.message.contains(&rendered) {
            error.message = format!("{} ({rendered})", error.message);
        }
        error
    })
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

/// Most ancestor symlinks followed while resolving one path.
const MAX_ANCESTOR_SYMLINK_HOPS: usize = 8;

/// What the ancestor resolver needs to know about one path (an `lstat`, never followed).
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum AncestorEntry {
    Directory { uid: u32, mode: u32 },
    Symlink { uid: u32, target: PathBuf },
    Other,
}

#[cfg(unix)]
fn lstat_entry(path: &Path) -> Option<AncestorEntry> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return None;
    };
    if metadata.file_type().is_symlink() {
        let Ok(target) = fs::read_link(path) else {
            return None;
        };
        Some(AncestorEntry::Symlink {
            uid: metadata.uid(),
            target,
        })
    } else if metadata.is_dir() {
        Some(AncestorEntry::Directory {
            uid: metadata.uid(),
            mode: metadata.permissions().mode(),
        })
    } else {
        Some(AncestorEntry::Other)
    }
}

/// Pure decision: an ancestor symlink may be followed only when the symlink is owned by root and
/// the directory containing it is a root-owned directory that is not group/other-writable
/// (sticky does not qualify), so no other user could have planted or replaced it.
#[cfg(unix)]
fn trusted_ancestor_symlink(link_uid: u32, container_uid: u32, container_mode: u32) -> bool {
    link_uid == 0 && container_uid == 0 && container_mode & 0o022 == 0
}

/// Replace trusted ancestor symlinks (all but the final component) by their targets, up to
/// `MAX_ANCESTOR_SYMLINK_HOPS`. Any other symlink, or a symlink in a writable or sticky
/// directory, is left in place for the no-follow walk to refuse. The final component is never
/// followed.
#[cfg(unix)]
fn resolve_trusted_ancestor_symlinks(
    path: &Path,
    lookup: &dyn Fn(&Path) -> Option<AncestorEntry>,
) -> Result<PathBuf, String> {
    use std::path::Component;
    let mut current = path.to_path_buf();
    let mut hops = 0;
    'restart: loop {
        let components: Vec<Component<'_>> = current.components().collect();
        let mut resolved = PathBuf::new();
        for (index, component) in components.iter().enumerate() {
            let is_final = index + 1 == components.len();
            match component {
                Component::RootDir => resolved.push("/"),
                Component::Normal(name) => {
                    let candidate = resolved.join(name);
                    if !is_final {
                        if let Some(AncestorEntry::Symlink { uid, target }) = lookup(&candidate) {
                            let trusted = matches!(
                                lookup(&resolved),
                                Some(AncestorEntry::Directory { uid: container_uid, mode })
                                    if trusted_ancestor_symlink(uid, container_uid, mode)
                            );
                            if !trusted {
                                // Left for the no-follow walk, which refuses it.
                                resolved = candidate;
                                continue;
                            }
                            hops += 1;
                            if hops > MAX_ANCESTOR_SYMLINK_HOPS {
                                return Err(format!(
                                    "more than {MAX_ANCESTOR_SYMLINK_HOPS} ancestor symlinks (loop?) at '{}'",
                                    candidate.display()
                                ));
                            }
                            let mut next = if target.is_absolute() {
                                target
                            } else {
                                resolved.join(target)
                            };
                            for rest in &components[index + 1..] {
                                next.push(rest.as_os_str());
                            }
                            current = next;
                            continue 'restart;
                        }
                    }
                    resolved = candidate;
                }
                other => resolved.push(other.as_os_str()),
            }
        }
        return Ok(current);
    }
}

#[cfg(all(test, unix))]
mod ancestor_symlink_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn dir(uid: u32, mode: u32) -> AncestorEntry {
        AncestorEntry::Directory { uid, mode }
    }

    fn link(uid: u32, target: &str) -> AncestorEntry {
        AncestorEntry::Symlink {
            uid,
            target: PathBuf::from(target),
        }
    }

    fn resolve(entries: &[(&str, AncestorEntry)], path: &str) -> Result<PathBuf, String> {
        let map: BTreeMap<PathBuf, AncestorEntry> = entries
            .iter()
            .map(|(name, entry)| (PathBuf::from(name), entry.clone()))
            .collect();
        resolve_trusted_ancestor_symlinks(Path::new(path), &|candidate| map.get(candidate).cloned())
    }

    #[test]
    fn root_symlink_in_a_root_dir_is_followed_like_macos_var() {
        let entries = [
            ("/", dir(0, 0o755)),
            ("/var", link(0, "private/var")),
            ("/private", dir(0, 0o755)),
        ];
        assert_eq!(
            resolve(&entries, "/var/folders/T/stage").unwrap(),
            PathBuf::from("/private/var/folders/T/stage")
        );
    }

    #[test]
    fn symlinks_in_writable_or_sticky_dirs_or_owned_by_others_are_not_followed() {
        for (name, entries) in [
            (
                "sticky 1777 container",
                vec![("/", dir(0, 0o1777)), ("/var", link(0, "private/var"))],
            ),
            (
                "group-writable container",
                vec![("/", dir(0, 0o775)), ("/var", link(0, "private/var"))],
            ),
            (
                "user-owned container",
                vec![("/", dir(501, 0o755)), ("/var", link(0, "private/var"))],
            ),
            (
                "user-owned symlink",
                vec![("/", dir(0, 0o755)), ("/var", link(501, "private/var"))],
            ),
        ] {
            // Unchanged path: the no-follow walk then refuses the symlink component.
            assert_eq!(
                resolve(&entries, "/var/x/y").unwrap(),
                PathBuf::from("/var/x/y"),
                "{name}"
            );
        }
    }

    #[test]
    fn a_symlink_loop_stops_at_the_hop_limit() {
        let entries = [
            ("/", dir(0, 0o755)),
            ("/a", link(0, "/b")),
            ("/b", link(0, "/a")),
        ];
        let error = resolve(&entries, "/a/x/y").unwrap_err();
        assert!(error.contains("ancestor symlinks"), "{error}");
    }

    #[test]
    fn the_final_component_is_never_followed() {
        let entries = [("/", dir(0, 0o755)), ("/var", link(0, "private/var"))];
        assert_eq!(resolve(&entries, "/var").unwrap(), PathBuf::from("/var"));
    }

    #[test]
    fn the_decision_is_pure() {
        assert!(trusted_ancestor_symlink(0, 0, 0o755));
        assert!(!trusted_ancestor_symlink(0, 0, 0o1777));
        assert!(!trusted_ancestor_symlink(0, 0, 0o775));
        assert!(!trusted_ancestor_symlink(1, 0, 0o755));
        assert!(!trusted_ancestor_symlink(0, 1, 0o755));
    }
}

/// Single workspace durable-primitive allowlist. Every `(path, function)` listed here owns a
/// durable write (or durable permission/mode transition) and calls the durable observation seam
/// exactly once. `stage-policy` derives its allowlist from this one list instead of per-crate copies.
#[doc(hidden)]
pub const DURABLE_PRIMITIVES: &[&str] = &[
    "ensure_private_dir_inner",
    "create_private_dir_checked_inner",
    "create_private_dir_exclusive_at_inner",
    "walk_private_dir",
    "write_atomic_private_inner",
    "write_atomic_trusted_file_inner",
    "remove_stale_trusted_temps_inner",
    "write_atomic_private_stream_inner",
    "write_atomic_user_inner",
    "write_atomic_user_with_mode_inner",
    "write_atomic_user_stream_inner",
    "append_bytes_private_inner",
    "sync_file_inner",
    "remove_file_if_exists_inner",
    "remove_dir_all_if_exists_inner",
    "make_tree_writable_inner",
    "set_tree_read_only_inner",
    "rename_file_inner",
    "truncate_file_inner",
    "lock_exclusive_inner",
    "try_lock_exclusive_inner",
    "lock_shared_inner",
    "open_lock_file_inner",
];
