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

/// `sysctl([CTL_KERN, KERN_PROC, KERN_PROC_PID, pid])`: the kernel's own start time of a process,
/// to the microsecond. This is what `ps` reads and, unlike `proc_pidinfo`, it is not limited to
/// processes of the caller's own uid (root, the helper and the stage account must be readable).
#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "sysctl KERN_PROC_PID is the only exact cross-uid process start time on macOS"
)]
mod proc_start {
    use super::StartTime;

    /// `sizeof(struct kinfo_proc)` on 64-bit macOS (`<sys/sysctl.h>`, macOS SDK, `struct
    /// kinfo_proc { struct extern_proc kp_proc; struct eproc kp_eproc; }`); the call must return
    /// exactly this many bytes or the layout below cannot be trusted. The `libc` crate does not
    /// export `kinfo_proc`/`extern_proc` for apple targets, hence the head struct below, taken from
    /// `struct extern_proc` in `<sys/proc.h>` (LP64: timeval, two pointers, int, char, pid_t).
    const KINFO_PROC_SIZE: usize = 648;

    /// The head of `struct kinfo_proc`, which starts with `struct extern_proc`: its union begins
    /// with `p_starttime`, followed by two pointers, `p_flag`, `p_stat` and `p_pid`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ExternProcHead {
        p_starttime: libc::timeval,
        p_vmspace: usize,
        p_sigacts: usize,
        p_flag: i32,
        p_stat: u8,
        p_pid: i32,
    }

    const _: () = assert!(std::mem::offset_of!(ExternProcHead, p_starttime) == 0);
    const _: () = assert!(std::mem::offset_of!(ExternProcHead, p_vmspace) == 16);
    const _: () = assert!(std::mem::offset_of!(ExternProcHead, p_sigacts) == 24);
    const _: () = assert!(std::mem::offset_of!(ExternProcHead, p_flag) == 32);
    const _: () = assert!(std::mem::offset_of!(ExternProcHead, p_stat) == 36);
    const _: () = assert!(std::mem::offset_of!(ExternProcHead, p_pid) == 40);
    const _: () = assert!(KINFO_PROC_SIZE == 648);
    const _: () = assert!(std::mem::size_of::<ExternProcHead>() <= KINFO_PROC_SIZE);

    #[repr(C, align(8))]
    struct Buffer([u8; KINFO_PROC_SIZE]);

    pub fn process_start_time(pid: u32) -> StartTime {
        let Ok(raw_pid) = i32::try_from(pid) else {
            return StartTime::Unreadable;
        };
        if raw_pid <= 0 {
            return StartTime::Unreadable;
        }
        let mut mib = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            raw_pid,
        ];
        let mut buffer = Buffer([0; KINFO_PROC_SIZE]);
        let mut length: libc::size_t = KINFO_PROC_SIZE;
        // SAFETY: `mib` has four entries, `buffer` is KINFO_PROC_SIZE writable bytes and
        // `length` says so; the new-value arguments are null/0 (a read-only query).
        let status = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                buffer.0.as_mut_ptr().cast::<libc::c_void>(),
                &raw mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if status != 0 {
            return StartTime::Unreadable;
        }
        // The kernel returns an empty result for a pid that does not exist.
        if length == 0 {
            return StartTime::Gone;
        }
        if length != KINFO_PROC_SIZE {
            return StartTime::Unreadable;
        }
        // SAFETY: `ExternProcHead` is plain C data no larger than the buffer (asserted above),
        // the buffer is initialized, and the read is unaligned-safe.
        let head = unsafe { std::ptr::read_unaligned(buffer.0.as_ptr().cast::<ExternProcHead>()) };
        if head.p_pid != raw_pid {
            return StartTime::Unreadable;
        }
        let (Ok(secs), Ok(micros)) = (
            u64::try_from(head.p_starttime.tv_sec),
            u64::try_from(head.p_starttime.tv_usec),
        ) else {
            return StartTime::Unreadable;
        };
        StartTime::Found { secs, micros }
    }
}
