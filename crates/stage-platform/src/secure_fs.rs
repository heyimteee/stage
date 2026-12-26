//! No-follow filesystem primitives for root-owned quarantine, staging and ownership walks.
//!
//! Every operation anchors on directory file descriptors opened with `O_NOFOLLOW|O_DIRECTORY`
//! and never follows a symlink in a caller-controlled tree.

use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{open, openat, renameat, AtFlags, OFlag, AT_FDCWD};
use nix::sys::stat::{fchmod, fstat, fstatat, Mode, SFlag};
use nix::unistd::{fchownat, unlinkat, Gid, Uid, UnlinkatFlags};

use stage_core::error::{ErrorCode, Phase, StageError};

/// Width-safe numeric conversion for platform-dependent stat/mode types (`mode_t` is `u16` on
/// macOS and `u32` on Linux; `st_dev` is `i32` on macOS and `u64` on Linux).
fn convert_width<T, U>(value: T, what: &str) -> Result<U, StageError>
where
    T: Copy + std::fmt::Display,
    U: TryFrom<T>,
{
    U::try_from(value)
        .map_err(|_| fs_error(format!("convert {what}"), format!("{value} out of range")))
}

fn mode_bits(mode: u32) -> Result<Mode, StageError> {
    Ok(Mode::from_bits_truncate(convert_width::<
        u32,
        nix::libc::mode_t,
    >(mode, "file mode")?))
}

fn fs_error(context: impl Into<String>, detail: impl std::fmt::Display) -> StageError {
    StageError::new(
        ErrorCode::HostIoError,
        Phase::Execute,
        format!("{}: {detail}", context.into()),
    )
}

fn poly_error(context: impl Into<String>, detail: impl std::fmt::Display) -> StageError {
    StageError::new(
        ErrorCode::PolicyHelperOpUnapproved,
        Phase::Execute,
        format!("{}: {detail}", context.into()),
    )
}

fn open_flags_dir() -> OFlag {
    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
}

/// Open an absolute directory path one component at a time, refusing any symlink component.
pub fn open_dir_path_nofollow(path: &Path) -> Result<OwnedFd, StageError> {
    if !path.is_absolute() {
        return Err(poly_error(
            "open directory without symlinks",
            format!("path '{}' is not absolute", path.display()),
        ));
    }
    let mut current = open(Path::new("/"), open_flags_dir(), Mode::empty())
        .map_err(|error| fs_error("open root directory", error))?;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                current = openat(&current, Path::new(name), open_flags_dir(), Mode::empty())
                    .map_err(|error| {
                        poly_error(
                            "open directory component without symlinks",
                            format!(
                                "{} under {}: {error}",
                                name.to_string_lossy(),
                                path.display()
                            ),
                        )
                    })?;
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(poly_error(
                    "open directory without symlinks",
                    format!("non-normal component in '{}'", path.display()),
                ))
            }
        }
    }
    Ok(current)
}

fn open_parent_private(path: &Path, owner_uid: u32) -> Result<(OwnedFd, PathBuf), StageError> {
    let name = path
        .file_name()
        .filter(|name| !name.is_empty() && *name != OsStr::new(".") && *name != OsStr::new(".."))
        .ok_or_else(|| {
            poly_error(
                "open private directory parent",
                format!("path '{}' has no safe file name", path.display()),
            )
        })?;
    let parent = path.parent().ok_or_else(|| {
        poly_error(
            "open private directory parent",
            format!("path '{}' has no parent", path.display()),
        )
    })?;
    let parent_fd = open_dir_path_nofollow(parent)?;
    let stat =
        fstat(&parent_fd).map_err(|error| fs_error("stat private directory parent", error))?;
    let mode = stat.st_mode & 0o777;
    let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
    let private_parent = stat.st_uid == owner_uid && mode == 0o700;
    let trusted_root_parent = owner_uid == 0 && stat.st_uid == 0 && mode & 0o022 == 0;
    if kind != SFlag::S_IFDIR || !(private_parent || trusted_root_parent) {
        return Err(poly_error(
            "verify private directory parent",
            format!(
                "'{}' must be a real private 0700 directory owned by uid {owner_uid} or a root-owned non-writable directory (found uid {}, mode {mode:04o})",
                parent.display(),
                stat.st_uid
            ),
        ));
    }
    Ok((parent_fd, PathBuf::from(name)))
}

/// Ensure a child directory exists as a real 0700 directory owned by `owner_uid`.
pub fn ensure_private_dir(path: &Path, owner_uid: u32) -> Result<(), StageError> {
    let (parent_fd, name) = open_parent_private(path, owner_uid)?;
    crate::store::create_private_dir_checked(path, owner_uid).map_err(|error| {
        fs_error(
            format!("ensure private directory {}", path.display()),
            error.message.clone(),
        )
    })?;
    verify_private_child(&parent_fd, &name, owner_uid, path)
}

/// Create a fresh empty 0700 directory owned by `owner_uid`; refuse an existing path.
///
/// Creation is EXCLUSIVE (`mkdirat` through the verified parent fd): anything already at the name,
/// including a directory another process creates after the existence check, is a refusal and is
/// left untouched. It is never adopted; contrast `store::create_private_dir_checked`, which
/// adopts a lost-race winner for shared directories.
pub fn create_fresh_private_dir(path: &Path, owner_uid: u32) -> Result<(), StageError> {
    if try_create_fresh_private_dir(path, owner_uid)? {
        Ok(())
    } else {
        Err(already_exists_error(path))
    }
}

/// Like [`create_fresh_private_dir`], but "something already holds the name" is the value
/// `Ok(false)` (nothing was touched) so callers can tell a lost race from a real failure without
/// reading an error message. `Ok(true)` means this call created the directory.
pub fn try_create_fresh_private_dir(path: &Path, owner_uid: u32) -> Result<bool, StageError> {
    create_fresh_private_dir_inner(path, owner_uid, || {})
}

fn already_exists_error(path: &Path) -> StageError {
    poly_error(
        "create fresh private directory",
        format!("'{}' already exists", path.display()),
    )
}

/// `between_check_and_create` runs after the existence check and before the create; tests use it
/// to plant the directory deterministically.
fn create_fresh_private_dir_inner(
    path: &Path,
    owner_uid: u32,
    between_check_and_create: impl FnOnce(),
) -> Result<bool, StageError> {
    let (parent_fd, name) = open_parent_private(path, owner_uid)?;
    match fstatat(&parent_fd, &name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(_) => return Ok(false),
        Err(Errno::ENOENT) => {}
        Err(error) => {
            return Err(fs_error(
                format!("stat fresh private directory {}", path.display()),
                error,
            ))
        }
    }
    if let Some(parent) = path.parent() {
        crate::store::verify_creatable_parent(parent)?;
    }
    between_check_and_create();
    if !crate::store::create_private_dir_exclusive_at(&parent_fd, name.as_os_str(), path)? {
        return Ok(false);
    }
    verify_private_child(&parent_fd, &name, owner_uid, path)?;
    Ok(true)
}

fn verify_private_child(
    parent_fd: &OwnedFd,
    name: &Path,
    owner_uid: u32,
    display_path: &Path,
) -> Result<(), StageError> {
    let stat = fstatat(parent_fd, name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|error| {
        fs_error(
            format!("stat private directory {}", display_path.display()),
            error,
        )
    })?;
    let mode = stat.st_mode & 0o777;
    let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
    if kind != SFlag::S_IFDIR || stat.st_uid != owner_uid || mode != 0o700 {
        return Err(poly_error(
            "verify private directory",
            format!(
                "'{}' must be a real 0700 directory owned by uid {owner_uid} (found uid {}, mode {mode:04o})",
                display_path.display(),
                stat.st_uid
            ),
        ));
    }
    Ok(())
}

/// Create or update the stage golden-home directory without following symlinks.
///
/// The parent must be a real root-owned non-writable directory (or a private directory owned by
/// the current uid), and the home path must resolve through no symlink component. Ownership and
/// mode are applied through the opened directory fd; existing extended attributes are cleared on
/// that fd and the profile marker is set on the fd on macOS.
pub fn prepare_golden_home(
    home: &Path,
    owner_uid: u32,
    owner_gid: u32,
    mode: u32,
    profile_hash: &str,
) -> Result<(), StageError> {
    let parent_owner = crate::unix::current_uid()?;
    let (parent_fd, name) = open_parent_private(home, parent_owner)?;
    match fstatat(&parent_fd, &name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => {
            let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
            if kind != SFlag::S_IFDIR {
                return Err(poly_error(
                    "prepare golden home",
                    format!("'{}' exists and is not a real directory", home.display()),
                ));
            }
        }
        Err(Errno::ENOENT) => {
            crate::store::create_private_dir_checked(home, parent_owner).map_err(|error| {
                fs_error(
                    format!("create golden home {}", home.display()),
                    error.message.clone(),
                )
            })?;
        }
        Err(error) => {
            return Err(fs_error(
                format!("stat golden home {}", home.display()),
                error,
            ))
        }
    }
    let fd = openat(&parent_fd, &name, open_flags_dir(), Mode::empty()).map_err(|error| {
        poly_error(
            "open golden home without symlinks",
            format!("{}: {error}", home.display()),
        )
    })?;
    let stat = fstat(&fd)
        .map_err(|error| fs_error(format!("stat golden home {}", home.display()), error))?;
    let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
    if kind != SFlag::S_IFDIR {
        return Err(poly_error(
            "prepare golden home",
            format!("'{}' is not a real directory", home.display()),
        ));
    }
    nix::unistd::fchown(
        &fd,
        Some(Uid::from_raw(owner_uid)),
        Some(Gid::from_raw(owner_gid)),
    )
    .map_err(|error| {
        fs_error(
            format!("change golden home ownership {}", home.display()),
            error,
        )
    })?;
    fchmod(&fd, mode_bits(mode)?)
        .map_err(|error| fs_error(format!("change golden home mode {}", home.display()), error))?;
    clear_fd_xattrs(&fd, home)?;
    set_golden_profile_xattr(&fd, home, profile_hash)?;
    Ok(())
}

fn clear_fd_xattrs(fd: &OwnedFd, home: &Path) -> Result<(), StageError> {
    let size = match rustix::fs::flistxattr_query(fd) {
        Ok(size) => size,
        Err(error) if error == rustix::io::Errno::NOTSUP => return Ok(()),
        Err(error) if error == rustix::io::Errno::OPNOTSUPP => return Ok(()),
        Err(error) => {
            return Err(fs_error(
                format!("list golden home xattrs {}", home.display()),
                error,
            ))
        }
    };
    if size == 0 {
        return Ok(());
    }
    let mut names = vec![0u8; size];
    let len = rustix::fs::flistxattr(fd, &mut names)
        .map_err(|error| fs_error(format!("list golden home xattrs {}", home.display()), error))?;
    names.truncate(len);
    for name in names
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
    {
        match rustix::fs::fremovexattr(fd, name) {
            Ok(()) => {}
            Err(error) if error == rustix::io::Errno::NODATA => {}
            Err(error) if error == rustix::io::Errno::NOTSUP => {}
            Err(error) if error == rustix::io::Errno::OPNOTSUPP => {}
            Err(error) => {
                return Err(fs_error(
                    format!(
                        "clear golden home xattr '{}' on {}",
                        String::from_utf8_lossy(name),
                        home.display()
                    ),
                    error,
                ))
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn set_golden_profile_xattr(
    fd: &OwnedFd,
    home: &Path,
    profile_hash: &str,
) -> Result<(), StageError> {
    rustix::fs::fsetxattr(
        fd,
        b"org.stage.profile".as_slice(),
        profile_hash.as_bytes(),
        rustix::fs::XattrFlags::empty(),
    )
    .map_err(|error| {
        fs_error(
            format!("set golden home profile xattr {}", home.display()),
            error,
        )
    })
}

#[cfg(not(target_os = "macos"))]
fn set_golden_profile_xattr(
    _fd: &OwnedFd,
    _home: &Path,
    _profile_hash: &str,
) -> Result<(), StageError> {
    Ok(())
}

/// Verify an absolute path is a root-owned, non-writable directory tree with no symlink components.
pub fn verify_root_trusted_dir(path: &Path) -> Result<(), StageError> {
    if !path.is_absolute() {
        return Err(poly_error(
            "verify root trusted directory",
            format!("path '{}' is not absolute", path.display()),
        ));
    }
    let mut current = open(Path::new("/"), open_flags_dir(), Mode::empty())
        .map_err(|error| fs_error("open root directory", error))?;
    verify_root_dir_fd(&current, Path::new("/"))?;
    let mut walked = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                walked.push(name);
                current = openat(&current, Path::new(name), open_flags_dir(), Mode::empty())
                    .map_err(|error| {
                        poly_error(
                            "open root trusted directory",
                            format!("{}: {error}", walked.display()),
                        )
                    })?;
                verify_root_dir_fd(&current, &walked)?;
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(poly_error(
                    "verify root trusted directory",
                    format!("non-normal component in '{}'", path.display()),
                ))
            }
        }
    }
    Ok(())
}

fn verify_root_dir_fd(fd: &OwnedFd, path: &Path) -> Result<(), StageError> {
    let stat = fstat(fd).map_err(|error| fs_error("stat root trusted directory", error))?;
    let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
    let mode = stat.st_mode & 0o777;
    if kind != SFlag::S_IFDIR || stat.st_uid != 0 || mode & 0o022 != 0 {
        return Err(poly_error(
            "verify root trusted directory",
            format!(
                "'{}' must be a root-owned non-writable directory (uid {}, mode {mode:04o})",
                path.display(),
                stat.st_uid
            ),
        ));
    }
    Ok(())
}

fn check_entry_tree(dir: &mut Dir, display: &Path) -> Result<(), StageError> {
    let mut names = Vec::new();
    for entry in dir.iter() {
        let entry = entry.map_err(|error| fs_error("read directory entry", error))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(PathBuf::from(OsStr::from_bytes(bytes)));
    }
    for name in names {
        let stat = fstatat(&*dir, &name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|error| {
            fs_error(
                format!("stat entry {}", display.join(&name).display()),
                error,
            )
        })?;
        let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
        if kind == SFlag::S_IFREG && stat.st_nlink > 1 {
            return Err(poly_error(
                "refuse hard-linked regular file in staged home",
                format!(
                    "{} has {} links; refusing ownership change",
                    display.join(&name).display(),
                    stat.st_nlink
                ),
            ));
        }
        if kind == SFlag::S_IFDIR {
            let child_fd =
                openat(&*dir, &name, open_flags_dir(), Mode::empty()).map_err(|error| {
                    poly_error(
                        "open staged directory without symlinks",
                        format!("{}: {error}", display.join(&name).display()),
                    )
                })?;
            let mut child = Dir::from_fd(child_fd).map_err(|error| {
                fs_error(
                    format!("open staged directory {}", display.join(&name).display()),
                    error,
                )
            })?;
            check_entry_tree(&mut child, &display.join(&name))?;
        }
    }
    Ok(())
}

fn chown_entry_tree(dir: &mut Dir, display: &Path, uid: Uid, gid: Gid) -> Result<(), StageError> {
    let mut names = Vec::new();
    for entry in dir.iter() {
        let entry = entry.map_err(|error| fs_error("read directory entry", error))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(PathBuf::from(OsStr::from_bytes(bytes)));
    }
    for name in names {
        let stat = fstatat(&*dir, &name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|error| {
            fs_error(
                format!("stat staged entry {}", display.join(&name).display()),
                error,
            )
        })?;
        let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
        if kind == SFlag::S_IFDIR {
            let child_fd =
                openat(&*dir, &name, open_flags_dir(), Mode::empty()).map_err(|error| {
                    poly_error(
                        "open staged directory without symlinks",
                        format!("{}: {error}", display.join(&name).display()),
                    )
                })?;
            let mut child = Dir::from_fd(child_fd).map_err(|error| {
                fs_error(
                    format!("open staged directory {}", display.join(&name).display()),
                    error,
                )
            })?;
            chown_entry_tree(&mut child, &display.join(&name), uid, gid)?;
        }
        fchownat(
            &*dir,
            &name,
            Some(uid),
            Some(gid),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(|error| {
            fs_error(
                format!(
                    "change ownership without following {}",
                    display.join(&name).display()
                ),
                error,
            )
        })?;
    }
    Ok(())
}

/// Walk only `root` with no-follow semantics and give every entry to `uid:gid`. Regular files
/// with more than one hard link are refused before any ownership change.
pub fn chown_tree_no_follow(root: &Path, uid: u32, gid: u32) -> Result<(), StageError> {
    let root_fd = open_dir_path_nofollow(root)?;
    let mut root_dir = Dir::from_fd(root_fd).map_err(|error| fs_error("open tree root", error))?;
    check_entry_tree(&mut root_dir, root)?;
    // Re-open because iteration rewinds are fine, but keep a fresh fd for the ownership pass.
    let root_fd = open_dir_path_nofollow(root)?;
    let mut root_dir = Dir::from_fd(root_fd).map_err(|error| fs_error("open tree root", error))?;
    chown_entry_tree(&mut root_dir, root, Uid::from_raw(uid), Gid::from_raw(gid))?;
    let root_fd = open_dir_path_nofollow(root)?;
    nix::unistd::fchown(&root_fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
        .map_err(|error| fs_error(format!("change ownership of {}", root.display()), error))?;
    Ok(())
}

/// Set the mode of exactly the top directory without following symlinks.
pub fn chmod_dir_no_follow(path: &Path, mode: u32) -> Result<(), StageError> {
    let fd = open_dir_path_nofollow(path)?;
    fchmod(&fd, mode_bits(mode)?)
        .map_err(|error| fs_error(format!("change mode of {}", path.display()), error))?;
    Ok(())
}

fn remove_dir_contents(dir: &mut Dir, display: &Path) -> Result<(), StageError> {
    let mut names = Vec::new();
    for entry in dir.iter() {
        let entry = entry.map_err(|error| fs_error("read quarantine directory entry", error))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(PathBuf::from(OsStr::from_bytes(bytes)));
    }
    for name in names {
        let stat = fstatat(&*dir, &name, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(|error| {
            fs_error(
                format!("stat quarantined entry {}", display.join(&name).display()),
                error,
            )
        })?;
        let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
        if kind == SFlag::S_IFDIR {
            let child_fd =
                openat(&*dir, &name, open_flags_dir(), Mode::empty()).map_err(|error| {
                    poly_error(
                        "open quarantined directory without symlinks",
                        format!("{}: {error}", display.join(&name).display()),
                    )
                })?;
            let mut child = Dir::from_fd(child_fd).map_err(|error| {
                fs_error(
                    format!(
                        "open quarantined directory {}",
                        display.join(&name).display()
                    ),
                    error,
                )
            })?;
            remove_dir_contents(&mut child, &display.join(&name))?;
            unlinkat(&*dir, &name, UnlinkatFlags::RemoveDir).map_err(|error| {
                fs_error(
                    format!(
                        "remove quarantined directory {}",
                        display.join(&name).display()
                    ),
                    error,
                )
            })?;
        } else {
            unlinkat(&*dir, &name, UnlinkatFlags::NoRemoveDir).map_err(|error| {
                fs_error(
                    format!("unlink quarantined entry {}", display.join(&name).display()),
                    error,
                )
            })?;
        }
    }
    Ok(())
}

/// Recursively unlink a quarantined tree without following symlinks and without chown/chmod.
pub fn remove_tree_no_follow(root: &Path) -> Result<(), StageError> {
    let name = root
        .file_name()
        .filter(|name| !name.is_empty() && *name != OsStr::new(".") && *name != OsStr::new(".."))
        .ok_or_else(|| {
            poly_error(
                "remove quarantined tree",
                format!("path '{}' has no safe file name", root.display()),
            )
        })?;
    let parent = root.parent().ok_or_else(|| {
        poly_error(
            "remove quarantined tree",
            format!("path '{}' has no parent", root.display()),
        )
    })?;
    let parent_fd = open_dir_path_nofollow(parent)?;
    let target = PathBuf::from(name);
    let target_fd =
        openat(&parent_fd, &target, open_flags_dir(), Mode::empty()).map_err(|error| {
            poly_error(
                "open quarantined tree without symlinks",
                format!("{}: {error}", root.display()),
            )
        })?;
    let mut target_dir = Dir::from_fd(target_fd)
        .map_err(|error| fs_error(format!("open quarantined tree {}", root.display()), error))?;
    remove_dir_contents(&mut target_dir, root)?;
    unlinkat(&parent_fd, &target, UnlinkatFlags::RemoveDir)
        .map_err(|error| fs_error(format!("remove quarantined root {}", root.display()), error))?;
    Ok(())
}

/// Verify two real directories resolve to the same filesystem device (st_dev), proving a rename
/// between them cannot fail with EXDEV. Does not follow symlinks.
pub fn verify_same_device(first: &Path, second: &Path) -> Result<(), StageError> {
    let device = |path: &Path| -> Result<u64, StageError> {
        let stat = nix::sys::stat::lstat(path).map_err(|error| {
            fs_error(
                format!("lstat {} for same-device check", path.display()),
                error,
            )
        })?;
        let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
        if kind != SFlag::S_IFDIR {
            return Err(poly_error(
                "verify same device",
                format!("'{}' must be a real directory", path.display()),
            ));
        }
        convert_width::<_, u64>(stat.st_dev, "device id")
    };
    let first_dev = device(first)?;
    let second_dev = device(second)?;
    if first_dev != second_dev {
        return Err(poly_error(
            "verify same filesystem device",
            format!(
                "'{}' (dev {first_dev}) and '{}' (dev {second_dev}) are on different filesystems",
                first.display(),
                second.display()
            ),
        ));
    }
    Ok(())
}

/// Recursively remove a stale tree if it exists; a missing path is a successful no-op.
pub fn remove_tree_if_exists_no_follow(root: &Path) -> Result<(), StageError> {
    match nix::sys::stat::lstat(root) {
        Ok(_) => remove_tree_no_follow(root),
        Err(Errno::ENOENT) => Ok(()),
        Err(error) => Err(fs_error(
            format!("lstat quarantined cleanup target {}", root.display()),
            error,
        )),
    }
}

/// Restore a quarantined home back to the live home path when a crash left the live path
/// missing. Refuses to overwrite an existing live home; no-op when neither path exists.
pub fn restore_quarantined_home(home: &Path, quarantine_home: &Path) -> Result<(), StageError> {
    match nix::sys::stat::lstat(home) {
        Ok(_) => return Ok(()),
        Err(Errno::ENOENT) => {}
        Err(error) => {
            return Err(fs_error(
                format!("lstat home {} during recovery", home.display()),
                error,
            ))
        }
    }
    match nix::sys::stat::lstat(quarantine_home) {
        Ok(_) => rename_path(quarantine_home, home),
        Err(Errno::ENOENT) => Ok(()),
        Err(error) => Err(fs_error(
            format!(
                "lstat quarantined home {} during recovery",
                quarantine_home.display()
            ),
            error,
        )),
    }
}

/// Atomically rename a path without following either final symlink.
pub fn rename_path(src: &Path, dst: &Path) -> Result<(), StageError> {
    renameat(AT_FDCWD, src, AT_FDCWD, dst).map_err(|error| {
        fs_error(
            format!("rename {} to {}", src.display(), dst.display()),
            error,
        )
    })
}

/// Convenience for tests/fixtures: inspect a path's ownership and mode via no-follow stat.
pub fn lstat_identity(path: &Path) -> Result<(u32, u32, bool), StageError> {
    let stat = nix::sys::stat::lstat(path)
        .map_err(|error| fs_error(format!("lstat {}", path.display()), error))?;
    let kind = SFlag::from_bits_truncate(stat.st_mode & SFlag::S_IFMT.bits());
    Ok((
        stat.st_uid,
        convert_width::<_, u32>(stat.st_mode & 0o777, "file mode")?,
        kind == SFlag::S_IFDIR,
    ))
}

#[cfg(test)]
mod fresh_dir_race_tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn a_directory_created_between_check_and_create_is_refused_and_untouched() {
        let root = stage_test_support::short_temp_root().unwrap();
        let uid = crate::unix::current_uid().unwrap();
        let state = root.path().join("state");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&state)
            .unwrap();
        let target = state.join("fresh");
        let result = create_fresh_private_dir_inner(&target, uid, || {
            // Another process wins the race with a perfectly private directory of its own.
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&target)
                .unwrap();
        });
        assert!(
            !result.expect("losing the race is a value, not a failure"),
            "fresh creation must not adopt a racing directory"
        );
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
