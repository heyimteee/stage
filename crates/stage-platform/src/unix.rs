#![allow(clippy::result_large_err)]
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
        return Ok(uid.as_raw());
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

/// Read a private secret file opened without following symlinks. The file must be a regular
/// file owned by `expected_uid` with no group/other access bits (mode & 0o077 == 0).
pub fn read_private_secret_file(
    path: &std::path::Path,
    expected_uid: u32,
) -> Result<String, StageError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let flags = nix::fcntl::OFlag::O_RDONLY
        | nix::fcntl::OFlag::O_CLOEXEC
        | nix::fcntl::OFlag::O_NOFOLLOW;
    let fd = nix::fcntl::open(path, flags, nix::sys::stat::Mode::empty()).map_err(|error| {
        StageError::new(
            ErrorCode::ConfigSecretMissing,
            Phase::Preflight,
            format!(
                "open private secret {} without following symlinks: {error}",
                path.display()
            ),
        )
    })?;
    let mut file = std::fs::File::from(fd);
    let metadata = file.metadata().map_err(|error| {
        StageError::new(
            ErrorCode::ConfigSecretMissing,
            Phase::Preflight,
            format!("stat private secret {}: {error}", path.display()),
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(StageError::new(
            ErrorCode::ConfigSecretMissing,
            Phase::Preflight,
            format!("private secret {} must be a regular file", path.display()),
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if metadata.uid() != expected_uid {
        return Err(StageError::new(
            ErrorCode::ConfigSecretMissing,
            Phase::Preflight,
            format!(
                "private secret {} must be owned by euid {expected_uid} (found uid {})",
                path.display(),
                metadata.uid()
            ),
        ));
    }
    if mode & 0o077 != 0 {
        return Err(StageError::new(
            ErrorCode::ConfigSecretMissing,
            Phase::Preflight,
            format!(
                "private secret {} must not be group/other accessible (mode {mode:04o})",
                path.display()
            ),
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| {
        StageError::new(
            ErrorCode::ConfigSecretMissing,
            Phase::Preflight,
            format!("read private secret {}: {error}", path.display()),
        )
    })?;
    String::from_utf8(bytes).map_err(|_| {
        StageError::new(
            ErrorCode::ConfigSecretMissing,
            Phase::Preflight,
            format!("private secret {} is not UTF-8", path.display()),
        )
    })
}

#[cfg(test)]
mod private_secret_tests {
    use super::read_private_secret_file;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn fixture(name: &str, mode: u32, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "stage-private-secret-{}-{}-{name}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&path, contents).expect("write secret fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("chmod secret fixture");
        path
    }

    #[test]
    fn private_secret_requires_nofollow_owner_and_no_group_other_bits() {
        let uid = crate::unix::current_uid().expect("current uid");
        let good = fixture("good", 0o600, "secret\n");
        assert_eq!(
            read_private_secret_file(&good, uid).expect("valid secret"),
            "secret\n"
        );

        let link = good.with_extension("link");
        symlink(&good, &link).expect("symlink secret");
        assert!(read_private_secret_file(&link, uid).is_err(), "symlink must be refused");
        std::fs::remove_file(&link).expect("remove link");

        for mode in [0o640, 0o604, 0o660, 0o644] {
            let loose = fixture("loose", mode, "secret\n");
            assert!(
                read_private_secret_file(&loose, uid).is_err(),
                "mode {mode:o} must be refused"
            );
            std::fs::remove_file(&loose).expect("remove loose fixture");
        }

        assert!(
            read_private_secret_file(&good, uid.wrapping_add(1)).is_err(),
            "owner mismatch must be refused"
        );
        std::fs::remove_file(&good).expect("remove good fixture");
    }
}
