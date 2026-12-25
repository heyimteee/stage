//! OS path resolution for the local daemon socket and roots.

use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, StageError};

/// Maximum Unix socket path length accepted by bind(2), excluding the NUL terminator.
/// macOS `sun_path` is 104 bytes including the terminator, so 103 usable bytes is the
/// conservative cross-platform limit.
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 103;

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|value| !value.is_empty())
}

fn state_runtime_root() -> PathBuf {
    let home = non_empty_env("HOME").unwrap_or_else(|| String::from("."));
    let state_base = non_empty_env("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(home).join(".local/state"));
    state_base.join("stage").join("run").join("stage")
}

/// Short per-uid runtime root used as the macOS default when XDG_RUNTIME_DIR is unset.
/// `/private/tmp` is the real sticky directory behind macOS's `/tmp` symlink, so the
/// private-dir primitive never has to follow a symlink while validating it.
pub fn short_socket_runtime_root(uid: u32) -> PathBuf {
    #[cfg(target_os = "macos")]
    let base = PathBuf::from("/private/tmp");
    #[cfg(not(target_os = "macos"))]
    let base = PathBuf::from("/tmp");
    base.join(format!("stage-{uid}")).join("stage")
}

/// Optional explicit socket override from the caller environment.
pub fn socket_override() -> Option<PathBuf> {
    non_empty_env("STAGE_SOCKET").map(PathBuf::from)
}

/// Default per-user runtime root derived from STAGE_HOME/XDG_RUNTIME_DIR or platform fallbacks.
pub fn default_runtime_root() -> PathBuf {
    if let Some(home) = non_empty_env("STAGE_HOME") {
        return PathBuf::from(home).join("runtime");
    }
    if let Some(runtime_dir) = non_empty_env("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime_dir).join("stage");
    }
    #[cfg(target_os = "macos")]
    if let Ok(uid) = crate::unix::current_uid() {
        return short_socket_runtime_root(uid);
    }
    state_runtime_root()
}

/// Default per-user runtime socket path derived from XDG/STAGE_HOME environment roots.
pub fn default_socket_path() -> PathBuf {
    stage_core::api::control_socket_path(&default_runtime_root())
}

/// Reject socket paths that cannot fit in a Unix-domain socket address before touching the host.
pub fn validate_socket_path(path: &Path) -> Result<(), StageError> {
    let length = path.as_os_str().as_encoded_bytes().len();
    if length > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(StageError::new(
            ErrorCode::ConfigUsageInvalid,
            Phase::Preflight,
            format!(
                "control socket path '{}' is {length} bytes, exceeding the 104-byte sun_path limit (max {MAX_UNIX_SOCKET_PATH_BYTES} bytes)",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_macos_runtime_root_keeps_socket_paths_under_the_sun_path_limit() {
        let root = short_socket_runtime_root(501);
        let socket = stage_core::api::control_socket_path(&root);
        let expected_base = if cfg!(target_os = "macos") {
            "/private/tmp"
        } else {
            "/tmp"
        };
        assert_eq!(
            socket,
            PathBuf::from(format!("{expected_base}/stage-501/stage/control.sock"))
        );
        assert!(validate_socket_path(&socket).is_ok());
        let too_long = PathBuf::from("/tmp")
            .join("x".repeat(120))
            .join("control.sock");
        let error = validate_socket_path(&too_long).expect_err("too-long path must fail");
        assert_eq!(error.code, ErrorCode::ConfigUsageInvalid);
        let message = &error.message;
        assert!(
            message.contains(&too_long.display().to_string()),
            "{message}"
        );
        assert!(message.contains("104"), "{message}");
        assert!(message.contains("103"), "{message}");
    }
}
