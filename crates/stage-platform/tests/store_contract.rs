#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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

#[test]
fn checked_private_dir_enforces_owner_mode_and_no_symlink() {
    use std::os::unix::fs::symlink;
    let root = temp_root("checked");
    let uid = stage_platform::unix::current_uid().unwrap();
    let target = root.join("private");
    store::create_private_dir_checked(&target, uid).unwrap();
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o700
    );
    // Existing with wrong mode is refused, not chmodded.
    let loose = root.join("loose");
    fs::create_dir(&loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(store::create_private_dir_checked(&loose, uid).is_err());
    assert_eq!(
        fs::metadata(&loose).unwrap().permissions().mode() & 0o777,
        0o755
    );
    // Wrong owner expectation is refused.
    assert!(store::create_private_dir_checked(&target, uid + 1).is_err());
    // Symlink to a private directory is refused.
    let link = root.join("link");
    symlink(&target, &link).unwrap();
    assert!(store::create_private_dir_checked(&link, uid).is_err());
    cleanup(&root);
}

#[test]
fn lock_exclusive_requires_checked_private_parent_and_regular_owner_only_file() {
    use std::os::unix::fs::symlink;
    let root = temp_root("lock-hardening");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let uid = stage_platform::unix::current_uid().unwrap();

    let loose_parent = root.join("loose-parent");
    fs::create_dir(&loose_parent).unwrap();
    fs::set_permissions(&loose_parent, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        store::lock_exclusive(&loose_parent.join("store.lock")).is_err(),
        "lock parent must be a checked 0700 private directory"
    );

    let private = root.join("private");
    store::create_private_dir_checked(&private, uid).unwrap();
    let parent_link = root.join("parent-link");
    symlink(&private, &parent_link).unwrap();
    assert!(
        store::lock_exclusive(&parent_link.join("via-link.lock")).is_err(),
        "symlink lock parent must be refused via openat/O_NOFOLLOW"
    );
    let target = private.join("target");
    fs::write(&target, b"target").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    let link = private.join("symlink.lock");
    symlink(&target, &link).unwrap();
    assert!(
        store::lock_exclusive(&link).is_err(),
        "symlink lock file must be refused via O_NOFOLLOW"
    );
    assert_eq!(fs::read(&target).unwrap(), b"target");

    let loose = private.join("loose.lock");
    fs::write(&loose, b"").unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        store::lock_exclusive(&loose).is_err(),
        "existing lock file with non-0600 mode must be refused"
    );

    let good = private.join("good.lock");
    let guard = store::lock_exclusive(&good).unwrap();
    drop(guard);
    assert_eq!(
        fs::metadata(&good).unwrap().permissions().mode() & 0o777,
        0o600
    );
    cleanup(&root);
}
