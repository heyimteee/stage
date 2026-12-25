//! Read-only host disk availability probes (local only, no network).

use std::path::Path;

/// statvfs counters are u32 on macOS and u64 on Linux; a generic widening is lossless on both
/// and avoids a same-type conversion lint on whichever platform needs no conversion.
fn widen<T: Into<u64>>(value: T) -> u64 {
    value.into()
}

/// Available bytes for an unprivileged user at `path`, if the host can report it.
pub fn free_bytes(path: &Path) -> Option<u64> {
    let stats = nix::sys::statvfs::statvfs(path).ok()?;
    let fragment_size = widen(stats.fragment_size());
    let available = widen(stats.blocks_available());
    available.checked_mul(fragment_size)
}
