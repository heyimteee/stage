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
    let (secs, micros) = pidinfo::start_time(pid)?;
    Some(format!("macos:{secs}.{micros:06}"))
}

/// `proc_pidinfo(PROC_PIDTBSDINFO)`: the kernel's own start time of a process, to the
/// microsecond. The only FFI in this crate; the policy allowlists exactly this module.
#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "proc_pidinfo is the only exact process start time on macOS"
)]
mod pidinfo {
    pub fn start_time(pid: u32) -> Option<(u64, u64)> {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return None;
        };
        let size = std::mem::size_of::<libc::proc_bsdinfo>();
        let Ok(size_arg) = i32::try_from(size) else {
            return None;
        };
        // SAFETY: `proc_bsdinfo` is plain C data for which all-zero bytes are valid.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        // SAFETY: the buffer is `size` writable bytes and `proc_pidinfo` writes at most
        // `size_arg` of them; a failure (process gone, no permission) returns less than `size`.
        let written = unsafe {
            libc::proc_pidinfo(
                raw_pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast::<libc::c_void>(),
                size_arg,
            )
        };
        if written != size_arg || info.pbi_pid != pid {
            return None;
        }
        Some((info.pbi_start_tvsec, info.pbi_start_tvusec))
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
    fn a_dead_pid_has_no_identity() {
        assert!(ProcessIdentity::of(u32::MAX).is_none());
    }
}
