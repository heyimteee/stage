#![forbid(unsafe_code)]

//! Shared short, private temp/runtime roots for integration and unit tests.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_SOCKET_PATH_BYTES: usize = 103;
static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

fn short_base() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/private/tmp")
    }
    #[cfg(not(target_os = "macos"))]
    {
        let opencode = PathBuf::from("/tmp/opencode");
        let tmp = std::env::temp_dir();
        for candidate in [opencode, tmp, PathBuf::from("/tmp")] {
            if candidate.as_os_str().as_bytes().len() <= 20 && ancestor_safe(&candidate) {
                return candidate;
            }
        }
        PathBuf::from("/tmp")
    }
}

#[cfg(not(target_os = "macos"))]
fn ancestor_safe(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_dir() {
        return false;
    }
    let mode = metadata.permissions().mode();
    mode & 0o022 == 0 || mode & 0o1000 != 0
}

fn unique_tag() -> String {
    let seq = NEXT_ROOT.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let mixed = (u64::from(std::process::id())).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ nanos.rotate_left(17)
        ^ seq.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    format!("{:012x}", mixed & 0xFFFF_FFFF_FFFF)
}

/// A short, canonical, mode-0700 test root that removes itself on drop (including panics).
pub struct ShortTempRoot {
    path: PathBuf,
    tracker: Option<Arc<AtomicUsize>>,
}

pub fn short_temp_root() -> Result<ShortTempRoot, String> {
    ShortTempRoot::new()
}

pub fn short_temp_root_tracked(tracker: Arc<AtomicUsize>) -> Result<ShortTempRoot, String> {
    ShortTempRoot::tracked(tracker)
}

impl ShortTempRoot {
    pub fn new() -> Result<Self, String> {
        Self::create(None)
    }

    pub fn tracked(tracker: Arc<AtomicUsize>) -> Result<Self, String> {
        Self::create(Some(tracker))
    }

    fn create(tracker: Option<Arc<AtomicUsize>>) -> Result<Self, String> {
        let base = short_base();
        let canonical_base = fs::canonicalize(&base).map_err(|error| {
            format!(
                "canonicalize short test root base {}: {error}",
                base.display()
            )
        })?;
        let mut last_error = None;
        for _ in 0..16 {
            let candidate = canonical_base.join(format!("stg-{}", unique_tag()));
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&candidate) {
                Ok(()) => {
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).map_err(
                        |error| {
                            format!(
                                "set permissions on short test root {}: {error}",
                                candidate.display()
                            )
                        },
                    )?;
                    let canonical = fs::canonicalize(&candidate).map_err(|error| {
                        format!(
                            "canonicalize short test root {}: {error}",
                            candidate.display()
                        )
                    })?;
                    assert_eq!(
                        canonical, candidate,
                        "short test root must be canonical without symlinks"
                    );
                    let mode = fs::metadata(&candidate)
                        .map_err(|error| {
                            format!("stat short test root {}: {error}", candidate.display())
                        })?
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(
                        mode,
                        0o700,
                        "short test root {} must be private mode 0700, got {mode:o}",
                        candidate.display()
                    );
                    let socket = candidate.join("stage/control.sock");
                    let length = socket.as_os_str().as_bytes().len();
                    assert!(
                        length <= MAX_SOCKET_PATH_BYTES,
                        "short test root {} produces socket path {} ({length} bytes), which must be shorter than 104 bytes",
                        candidate.display(),
                        socket.display()
                    );
                    if let Some(tracker) = &tracker {
                        tracker.fetch_add(1, Ordering::SeqCst);
                    }
                    return Ok(Self {
                        path: candidate,
                        tracker,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_error = Some(error);
                }
                Err(error) => {
                    return Err(format!(
                        "create short test root {}: {error}",
                        candidate.display()
                    ));
                }
            }
        }
        Err(format!(
            "could not allocate unique short test root under {}: {last_error:?}",
            canonical_base.display()
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The XDG runtime root for this test root; `stage/control.sock` is always under the limit.
    pub fn runtime_dir(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for ShortTempRoot {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<OsStr> for ShortTempRoot {
    fn as_ref(&self) -> &OsStr {
        self.path.as_os_str()
    }
}

impl std::ops::Deref for ShortTempRoot {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl Drop for ShortTempRoot {
    fn drop(&mut self) {
        cleanup(&self.path);
        if !self.path.exists() {
            if let Some(tracker) = &self.tracker {
                tracker.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }
}

fn cleanup(root: &Path) {
    fn make_writable(path: &Path) {
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return;
        };
        if metadata.file_type().is_symlink() {
            return;
        }
        let mode = if metadata.is_dir() { 0o700 } else { 0o600 };
        if let Err(error) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
            eprintln!(
                "stage-test-support: set cleanup permissions on {}: {error}",
                path.display()
            );
        }
        if metadata.is_dir() {
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    make_writable(&entry.path());
                }
            }
        }
    }
    make_writable(root);
    if let Err(error) = fs::remove_dir_all(root) {
        if error.kind() != std::io::ErrorKind::NotFound {
            eprintln!(
                "stage-test-support: cleanup short test root {}: {error}",
                root.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_root_is_canonical_private_short_named_and_cleans_up() {
        let root = ShortTempRoot::new().expect("short root");
        let path = root.path().to_path_buf();
        assert!(path.as_os_str().as_bytes().len() < 40, "{}", path.display());
        #[cfg(target_os = "macos")]
        assert!(
            path.parent() == Some(Path::new("/private/tmp"))
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("stg-")),
            "{}",
            path.display()
        );
        assert_eq!(fs::canonicalize(&path).expect("canonical"), path);
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert_eq!(
            root.runtime_dir().join("stage/control.sock"),
            path.join("stage/control.sock")
        );
        assert!(path.join("stage/control.sock").as_os_str().as_bytes().len() <= 103);
        drop(root);
        assert!(!path.exists());
    }

    #[test]
    fn short_root_cleans_up_during_unwind() {
        let root = ShortTempRoot::new().expect("short root");
        let path = root.path().to_path_buf();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _root = root;
            panic!("panic cleanup");
        }));
        assert!(result.is_err());
        assert!(!path.exists(), "guard must remove root when a test panics");
    }
}
