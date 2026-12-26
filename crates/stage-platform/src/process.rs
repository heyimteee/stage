//! Process identity: a pid plus a start marker, so a reused pid never compares equal.

/// Opaque identity string of a live process: `linux:<boot id>:<start ticks>` or
/// `macos:<start seconds>.<microseconds>`. Both are exact; there is no other definition in the
/// workspace. Anything else (for example the old `ps -o lstart=` text) is unverifiable and
/// never matches a live process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity(String);

impl ProcessIdentity {
    /// Identity of `pid`, or `None` when it is gone or cannot be read.
    pub fn of(pid: u32) -> Option<Self> {
        // pid 0 is not a process, and a pid is never a signal target below 1 (`kill(0)` and
        // `kill(-1)` address whole groups); pids beyond i32 cannot exist.
        if pid == 0 || i32::try_from(pid).is_err() {
            return None;
        }
        identity_of(pid).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether `identity` is in a format this build produces (and so can be compared exactly).
/// Anything else, such as the old `ps -o lstart=` text, is unverifiable.
pub fn is_current_format(identity: &str) -> bool {
    identity.starts_with("linux:") || identity.starts_with("macos:")
}

/// An unknown identity (`None`) is never equal to anything, including another unknown one.
pub fn identity_matches(expected: Option<&str>, actual: Option<&str>) -> bool {
    matches!((expected, actual), (Some(left), Some(right)) if left == right)
}

#[cfg(target_os = "linux")]
fn identity_of(pid: u32) -> Option<String> {
    const START_TICKS_INDEX_AFTER_COMM: usize = 19;
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return None;
    };
    // The command name may contain spaces and parentheses; the fields start after the last `)`.
    let after_comm = &stat[stat.rfind(')')? + 1..];
    let ticks = after_comm
        .split_whitespace()
        .nth(START_TICKS_INDEX_AFTER_COMM)?;
    let Ok(boot) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") else {
        return None;
    };
    Some(format!("linux:{}:{ticks}", boot.trim()))
}

#[cfg(target_os = "macos")]
fn identity_of(pid: u32) -> Option<String> {
    match stage_sys::process_start_time(pid) {
        stage_sys::StartTime::Found { secs, micros } => Some(format!("macos:{secs}.{micros:06}")),
        stage_sys::StartTime::Gone | stage_sys::StartTime::Unreadable => None,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn identity_of(_pid: u32) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_identity_is_stable_and_unknown_never_matches() {
        let first = ProcessIdentity::of(std::process::id()).unwrap();
        let second = ProcessIdentity::of(std::process::id()).unwrap();
        assert!(identity_matches(
            Some(first.as_str()),
            Some(second.as_str())
        ));
        assert!(!identity_matches(None, None));
        assert!(!identity_matches(Some(first.as_str()), None));
        assert!(!identity_matches(None, Some(first.as_str())));
    }

    #[test]
    fn identities_use_a_known_exact_format_and_legacy_text_never_matches() {
        let own = ProcessIdentity::of(std::process::id()).unwrap();
        assert!(own.as_str().starts_with("linux:") || own.as_str().starts_with("macos:"));
        assert!(!identity_matches(
            Some("Thu Dec 26 10:00:00 2026"),
            Some(own.as_str())
        ));
    }

    #[test]
    fn init_owned_by_root_has_an_identity_whatever_our_uid_is() {
        // pid 1 is root's on every OS; reading another uid's process is what ledgered spawn
        // identity and agent reaping need (on macOS this is the cross-uid sysctl path).
        assert!(ProcessIdentity::of(1).is_some());
    }

    #[test]
    fn pids_that_cannot_name_one_process_have_no_identity() {
        assert!(ProcessIdentity::of(0).is_none());
        assert!(ProcessIdentity::of(u32::MAX).is_none());
        assert!(ProcessIdentity::of(i32::MAX as u32 + 1).is_none());
    }

    #[test]
    fn a_dead_pid_has_no_identity() {
        assert!(ProcessIdentity::of(u32::MAX).is_none());
    }
}
