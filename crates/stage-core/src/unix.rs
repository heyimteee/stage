#![allow(clippy::result_large_err)]
//! Safe Unix peer credential helpers.

use std::os::unix::net::UnixStream;

use crate::error::{ErrorCode, Phase, StageError};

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
