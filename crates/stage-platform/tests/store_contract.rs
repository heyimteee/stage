#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap private store fixtures and temp roots"
    )
)]

use stage_platform::store;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn temp_root(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("stage-store-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    root
}

fn cleanup(root: &Path) {
    let _ignored = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    let _ignored = fs::remove_dir_all(root);
}

#[test]
fn private_and_user_writes_never_chmod_existing_parent_directories() {
    let root = temp_root("modes");
    let existing = root.join("user-dir");
    fs::create_dir_all(&existing).unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
    store::write_atomic_user(&existing.join("export.json"), b"{}\n").unwrap();
    assert_eq!(
        fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
        0o755,
        "user output must not chmod an existing user directory"
    );
    assert_eq!(
        fs::metadata(existing.join("export.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    store::write_atomic_private(&existing.join("state.json"), b"{}\n", 0o600).unwrap();
    assert_eq!(
        fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
        0o755,
        "private-root write must not chmod an existing directory"
    );
    assert_eq!(
        fs::metadata(existing.join("state.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let new_private = root.join("private/nested");
    store::ensure_private_dir(&new_private).unwrap();
    assert_eq!(
        fs::metadata(root.join("private"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&new_private).unwrap().permissions().mode() & 0o777,
        0o700
    );
    cleanup(&root);
}
