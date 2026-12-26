//! Signalling a recorded process only while it is still the process that was recorded
//! (contract §4, corpus 28/29).

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_platform::process::{identity_matches, ProcessIdentity};

/// An app the agent launched: its pid and the identity string read right after launch.
pub struct AppRecord {
    pub pid: u32,
    pub start_identity: Option<String>,
}

/// Send `signal` only if `pid` still has the recorded identity. A missing record identity, an
/// unreadable live identity or a mismatch is `driver.stale_ref` and sends nothing.
pub fn signal_if_current(
    record: &AppRecord,
    signal: nix::sys::signal::Signal,
) -> Result<(), StageError> {
    let stale = |reason: &str| {
        StageError::new(
            ErrorCode::DriverStaleRef,
            Phase::Execute,
            format!(
                "the recorded process is not the live one at pid {}: {reason}",
                record.pid
            ),
        )
    };
    // Never reach `kill(0)` or `kill(-1)`: group and broadcast targets are not an app.
    if record.pid == 0 {
        return Err(stale("pid 0 is not a process"));
    }
    let live = ProcessIdentity::of(record.pid);
    if !identity_matches(
        record.start_identity.as_deref(),
        live.as_ref().map(ProcessIdentity::as_str),
    ) {
        return Err(stale("identity unknown or different"));
    }
    let pid = i32::try_from(record.pid).map_err(|_| stale("pid out of range"))?;
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal).map_err(|error| {
        StageError::new(
            ErrorCode::HostIoError,
            Phase::Execute,
            format!("signal pid {}: {error}", record.pid),
        )
    })
}
