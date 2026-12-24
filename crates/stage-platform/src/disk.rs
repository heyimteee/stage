//! Read-only host disk availability probes (local only, no network).

use std::path::Path;

/// Available bytes for an unprivileged user at `path`, if the host can report it.
pub fn free_bytes(path: &Path) -> Option<u64> {
    let stats = nix::sys::statvfs::statvfs(path).ok()?;
    let fragment_size = stats.fragment_size();
    let available = stats.blocks_available();
    available.checked_mul(fragment_size)
}
