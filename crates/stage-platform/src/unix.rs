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
