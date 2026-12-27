//! Safe Unix peer credential helpers.

use std::os::unix::net::UnixStream;

use stage_core::durable::{self, DurableWriteClass};
use stage_core::error::{ErrorCode, Phase, StageError};

/// Return the effective UID of the peer connected to a Unix-domain socket.
pub fn peer_uid(stream: &UnixStream) -> Result<u32, StageError> {
    #[cfg(target_os = "linux")]
    {
        let credentials =
            nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)
                .map_err(peer_error)?;
        Ok(credentials.uid())
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        let (uid, _gid) = nix::unistd::getpeereid(stream).map_err(peer_error)?;
        Ok(uid.as_raw())
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        let _ = stream;
        Err(StageError::new(
            ErrorCode::PolicyPeerDenied,
            Phase::Preflight,
            "peer credential verification is unavailable on this platform",
        ))
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
fn peer_error(error: nix::errno::Errno) -> StageError {
    let mut stage_error = StageError::new(
        ErrorCode::PolicyPeerDenied,
        Phase::Preflight,
        format!("peer credential check failed: {error}"),
    );
    stage_error.retryable = false;
    stage_error
}

/// Credentials of the process at the other end of a Unix socket. `pid` is `None` when the
/// platform could not report it, which callers must treat as a denial, never as a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub uid: u32,
    pub pid: Option<u32>,
}

/// Read the peer's uid and pid (`SO_PEERCRED` on Linux, `getpeereid` + `LOCAL_PEERPID` on macOS).
pub fn peer_cred(stream: &UnixStream) -> Result<PeerCred, StageError> {
    #[cfg(target_os = "linux")]
    {
        let credentials =
            nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)
                .map_err(peer_error)?;
        Ok(PeerCred {
            uid: credentials.uid(),
            pid: u32::try_from(credentials.pid())
                .ok()
                .filter(|pid| *pid != 0),
        })
    }
    #[cfg(target_os = "macos")]
    {
        let uid = peer_uid(stream)?;
        let pid = nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::LocalPeerPid)
            .map_err(peer_error)?;
        Ok(PeerCred {
            uid,
            pid: u32::try_from(pid).ok().filter(|pid| *pid != 0),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = stream;
        Err(StageError::new(
            ErrorCode::PolicyPeerDenied,
            Phase::Preflight,
            "peer pid verification is unavailable on this platform",
        ))
    }
}

/// Decide whether a peer UID is allowed to drive the per-user daemon.
pub fn peer_allowed(peer_uid: u32, owner_uid: u32) -> bool {
    peer_uid == owner_uid
}

/// Verify that the connected daemon socket belongs to the expected local uid.
pub fn verify_peer_uid(
    stream: &UnixStream,
    expected_uid: u32,
    socket_path: &std::path::Path,
) -> Result<(), StageError> {
    let peer_uid = peer_uid(stream)?;
    if !peer_allowed(peer_uid, expected_uid) {
        return Err(StageError::new(
            ErrorCode::PolicyPeerDenied,
            Phase::Preflight,
            format!(
                "daemon control socket '{}' rejected peer uid {peer_uid}: expected uid {expected_uid}",
                socket_path.display()
            ),
        ));
    }
    Ok(())
}

/// Current effective UID of this process.
pub fn current_uid() -> Result<u32, StageError> {
    #[cfg(unix)]
    {
        Ok(nix::unistd::geteuid().as_raw())
    }
    #[cfg(not(unix))]
    {
        Err(StageError::new(
            ErrorCode::PolicyPeerDenied,
            Phase::Preflight,
            "current uid is unavailable on this platform",
        ))
    }
}

/// Resolve a local group name to its numeric gid.
pub fn group_gid(name: &str) -> Result<u32, StageError> {
    let group = nix::unistd::Group::from_name(name)
        .map_err(|error| {
            StageError::new(
                ErrorCode::HostIoError,
                Phase::Execute,
                format!("resolve group '{name}': {error}"),
            )
        })?
        .ok_or_else(|| {
            StageError::new(
                ErrorCode::HostIoError,
                Phase::Execute,
                format!("group '{name}' does not exist"),
            )
        })?;
    Ok(group.gid.as_raw())
}

/// Set socket permissions without changing any directory permissions.
pub fn set_file_permissions(path: &std::path::Path, mode: u32) -> Result<(), StageError> {
    durable::tag(
        "unix.set_file_permissions",
        DurableWriteClass::Authoritative,
        set_file_permissions_inner(path, mode),
    )
}

fn set_file_permissions_inner(path: &std::path::Path, mode: u32) -> Result<(), StageError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|error| {
        StageError::new(
            ErrorCode::HostIoError,
            Phase::Report,
            format!("permission error for socket file: {error}"),
        )
    })?;
    durable::observe(
        "unix.set_file_permissions",
        DurableWriteClass::Authoritative,
    )
    .map_err(|error| {
        StageError::new(
            ErrorCode::HostIoError,
            Phase::Report,
            format!("permission error for socket file: {error}"),
        )
    })?;
    Ok(())
}

/// Identity of a Unix domain socket path verified by lstat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketIdentity {
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
}

/// Inspect `path` and require it to be a Unix socket owned by some uid.
pub fn socket_identity(path: &std::path::Path) -> Result<Option<SocketIdentity>, StageError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(StageError::new(
                ErrorCode::HostIoError,
                Phase::Report,
                format!("stat control socket path: {error}"),
            ))
        }
    };
    if !metadata.file_type().is_socket() {
        return Err(StageError::new(
            ErrorCode::HostIoError,
            Phase::Preflight,
            format!(
                "control socket path '{}' exists but is not a Unix socket; refusing to replace it",
                path.display()
            ),
        ));
    }
    Ok(Some(SocketIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
        uid: metadata.uid(),
    }))
}

/// Functions in this module that own durable writes and emit exactly one observation per write.
#[doc(hidden)]
pub const DURABLE_PRIMITIVES: &[&str] = &["set_file_permissions_inner"];

/// Open a local terminal/device path read-write without following symlinks (used for the
/// interactive approval prompt on `/dev/tty`).
pub fn open_tty_read_write(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let flags =
        nix::fcntl::OFlag::O_RDWR | nix::fcntl::OFlag::O_CLOEXEC | nix::fcntl::OFlag::O_NOFOLLOW;
    let fd = nix::fcntl::open(path, flags, nix::sys::stat::Mode::empty())
        .map_err(std::io::Error::from)?;
    Ok(std::fs::File::from(fd))
}

/// Metadata of a candidate secret file, separated from the stat call so it can be checked purely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretFileMeta {
    pub is_file: bool,
    pub uid: u32,
    pub mode: u32,
    pub nlink: u64,
}

/// Pure decision for a private secret file: a regular file owned by `expected_uid` with no
/// group/other access bits and, when `require_single_link`, exactly one link.
pub fn check_private_secret_meta(
    meta: &SecretFileMeta,
    expected_uid: u32,
    require_single_link: bool,
) -> Result<(), String> {
    if !meta.is_file {
        return Err(String::from("must be a regular file"));
    }
    if meta.uid != expected_uid {
        return Err(format!(
            "must be owned by euid {expected_uid} (found uid {})",
            meta.uid
        ));
    }
    let mode = meta.mode & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "must not be group/other accessible (mode {mode:04o})"
        ));
    }
    if require_single_link && meta.nlink != 1 {
        return Err(format!("must have exactly one link (found {})", meta.nlink));
    }
    Ok(())
}

/// Read a private secret file opened without following symlinks. The file must be a regular
/// file owned by `expected_uid` with no group/other access bits (mode & 0o077 == 0).
pub fn read_private_secret_file(
    path: &std::path::Path,
    expected_uid: u32,
) -> Result<String, StageError> {
    read_private_secret(path, expected_uid, false)
}

/// Like [`read_private_secret_file`], and additionally refuses a file with more than one link.
pub fn read_private_secret_file_single_link(
    path: &std::path::Path,
    expected_uid: u32,
) -> Result<String, StageError> {
    read_private_secret(path, expected_uid, true)
}

fn read_private_secret(
    path: &std::path::Path,
    expected_uid: u32,
    require_single_link: bool,
) -> Result<String, StageError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let secret_error = |message: String| {
        StageError::new(ErrorCode::ConfigSecretMissing, Phase::Preflight, message)
    };
    // O_NONBLOCK keeps an open of a FIFO from blocking; the regular-file check then refuses it.
    let flags = nix::fcntl::OFlag::O_RDONLY
        | nix::fcntl::OFlag::O_CLOEXEC
        | nix::fcntl::OFlag::O_NOFOLLOW
        | nix::fcntl::OFlag::O_NONBLOCK;
    let fd = nix::fcntl::open(path, flags, nix::sys::stat::Mode::empty()).map_err(|error| {
        secret_error(format!(
            "open private secret {} without following symlinks: {error}",
            path.display()
        ))
    })?;
    let mut file = std::fs::File::from(fd);
    let metadata = file.metadata().map_err(|error| {
        secret_error(format!("stat private secret {}: {error}", path.display()))
    })?;
    check_private_secret_meta(
        &SecretFileMeta {
            is_file: metadata.file_type().is_file(),
            uid: metadata.uid(),
            mode: metadata.permissions().mode(),
            nlink: metadata.nlink(),
        },
        expected_uid,
        require_single_link,
    )
    .map_err(|reason| secret_error(format!("private secret {} {reason}", path.display())))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| {
        secret_error(format!("read private secret {}: {error}", path.display()))
    })?;
    String::from_utf8(bytes)
        .map_err(|_| secret_error(format!("private secret {} is not UTF-8", path.display())))
}
