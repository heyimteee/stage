//! Process identity: a pid plus a start marker, so a reused pid never compares equal.

/// Opaque identity string of a live process (`linux:<boot id>:<start ticks>` or
/// `macos:<ps lstart>`). One-second resolution on macOS until the agent reads `proc_pidinfo`
/// (the exact start time needs a syscall wrapper that lives in `stage-driverd`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity(String);

impl ProcessIdentity {
    /// Identity of `pid`, or `None` when it is gone or cannot be read.
    pub fn of(pid: u32) -> Option<Self> {
        identity_of(pid).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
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
    let output = std::process::Command::new("ps")
        .args(["-o", "lstart=", "-p", &pid.to_string()])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!text.is_empty()).then(|| format!("macos:{text}"))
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
    fn a_dead_pid_has_no_identity() {
        assert!(ProcessIdentity::of(u32::MAX).is_none());
    }
}
