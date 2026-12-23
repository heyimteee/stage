//! OS path resolution for the local daemon socket and roots.

use std::path::PathBuf;

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|value| !value.is_empty())
}

/// Optional explicit socket override from the caller environment.
pub fn socket_override() -> Option<PathBuf> {
    non_empty_env("STAGE_SOCKET").map(PathBuf::from)
}

/// Default per-user runtime socket path derived from XDG/STAGE_HOME environment roots.
pub fn default_socket_path() -> PathBuf {
    if let Some(home) = non_empty_env("STAGE_HOME") {
        return stage_core::api::control_socket_path(&PathBuf::from(home).join("runtime"));
    }
    if let Some(runtime_dir) = non_empty_env("XDG_RUNTIME_DIR") {
        return stage_core::api::control_socket_path(&PathBuf::from(runtime_dir).join("stage"));
    }
    let home = non_empty_env("HOME").unwrap_or_else(|| String::from("."));
    let state_base = non_empty_env("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(home).join(".local/state"));
    stage_core::api::control_socket_path(&state_base.join("stage").join("run").join("stage"))
}
