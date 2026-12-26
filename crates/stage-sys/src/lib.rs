//! The workspace's only FFI: small audited system calls with safe signatures.
//!
//! Every other crate forbids it; the workspace policy allowlists exactly the modules in this file
//! (named in `stage-policy`). Each module is macOS-only and exposes a safe function.

/// What the kernel said about a process's start time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTime {
    Found {
        secs: u64,
        micros: u64,
    },
    /// The process does not exist (or no longer does).
    Gone,
    /// The kernel refused or returned something unexpected; the start time is unknown.
    Unreadable,
}

#[cfg(target_os = "macos")]
pub use proc_start::process_start_time;

/// `proc_pidinfo(PROC_PIDTBSDINFO)`: the kernel's own start time of a process, to the microsecond.
#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "proc_pidinfo is the only exact process start time on macOS"
)]
mod proc_start {
    use super::StartTime;

    pub fn process_start_time(pid: u32) -> StartTime {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return StartTime::Unreadable;
        };
        let size = std::mem::size_of::<libc::proc_bsdinfo>();
        let Ok(size_arg) = i32::try_from(size) else {
            return StartTime::Unreadable;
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
            return StartTime::Unreadable;
        }
        StartTime::Found {
            secs: info.pbi_start_tvsec,
            micros: info.pbi_start_tvusec,
        }
    }
}
