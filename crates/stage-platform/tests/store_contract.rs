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

fn safe_temp_base() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/private/tmp")
    } else {
        PathBuf::from("/tmp")
    }
}

fn temp_root(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = safe_temp_base().join(format!("stage-store-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    root
}

fn cleanup(root: &Path) {
    let _ignored = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    let _ignored = fs::remove_dir_all(root);
}

#[test]
fn private_writes_refuse_non_private_parents_without_chmodding_and_user_writes_allow_them() {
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
    let error = store::write_atomic_private(&existing.join("state.json"), b"{}\n", 0o600)
        .expect_err("non-private existing parent must be refused");
    assert_eq!(error.code, stage_core::error::ErrorCode::HostIoError);
    let message = &error.message;
    assert!(
        message.contains(&existing.display().to_string()),
        "{message}"
    );
    assert!(message.contains("group/other"), "{message}");
    assert_eq!(
        fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
        0o755,
        "refusing a private root must not chmod the existing directory"
    );
    assert!(!existing.join("state.json").exists());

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
    store::write_atomic_private(&new_private.join("state.json"), b"{}\n", 0o600).unwrap();
    assert_eq!(
        fs::metadata(new_private.join("state.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    cleanup(&root);
}

#[test]
fn ensure_private_dir_rejects_symlink_roots_and_symlink_ancestors() {
    let root = temp_root("symlink");
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let error = store::ensure_private_dir(&link).expect_err("symlink root must be refused");
    assert_eq!(error.code, stage_core::error::ErrorCode::HostIoError);
    assert!(
        error.message.contains(&link.display().to_string()),
        "{}",
        error.message
    );
    assert!(error.message.contains("symlink"), "{}", error.message);

    let child = link.join("child");
    let error = store::ensure_private_dir(&child).expect_err("symlink ancestor must be refused");
    assert!(
        error.message.contains(&link.display().to_string()),
        "{}",
        error.message
    );
    assert!(error.message.contains("symlink"), "{}", error.message);
    assert!(!target.join("child").exists());
    cleanup(&root);
}

#[test]
fn ensure_private_dir_rejects_non_private_writable_and_foreign_like_roots() {
    let root = temp_root("reject");
    for (index, mode) in [0o777, 0o770, 0o755, 0o750, 0o705].into_iter().enumerate() {
        let dir = root.join(format!("mode-{index}"));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        let error = store::ensure_private_dir(&dir).expect_err("non-private root must be refused");
        assert_eq!(error.code, stage_core::error::ErrorCode::HostIoError);
        assert!(
            error.message.contains(&dir.display().to_string()),
            "{}",
            error.message
        );
        assert!(error.message.contains("group/other"), "{}", error.message);
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            mode,
            "refusal must never chmod someone else's or an existing directory"
        );
    }

    for (index, mode) in [0o777, 0o770, 0o775, 0o774].into_iter().enumerate() {
        let shared = root.join(format!("attacker-simulated-{index}"));
        fs::create_dir_all(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(mode)).unwrap();
        let child = shared.join("child");
        let error = store::ensure_private_dir(&child)
            .expect_err("group/other-writable non-sticky parent must be refused");
        assert!(
            error.message.contains(&shared.display().to_string()),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("write permission bits"),
            "{}",
            error.message
        );
        assert_eq!(
            fs::metadata(&shared).unwrap().permissions().mode() & 0o7777,
            mode
        );
        assert!(!child.exists());
    }

    let sticky_root = root.join("sticky-root");
    fs::create_dir_all(&sticky_root).unwrap();
    fs::set_permissions(&sticky_root, fs::Permissions::from_mode(0o1777)).unwrap();
    let error = store::ensure_private_dir(&sticky_root)
        .expect_err("non-private sticky root must be refused");
    assert!(error.message.contains("group/other"), "{}", error.message);
    assert_eq!(
        fs::metadata(&sticky_root).unwrap().permissions().mode() & 0o7777,
        0o1777
    );
    cleanup(&root);
}

#[test]
fn ensure_private_dir_accepts_private_roots_and_sticky_shared_parents() {
    let root = temp_root("accept");
    let private = root.join("private");
    fs::create_dir_all(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    store::ensure_private_dir(&private).unwrap();
    let nested = private.join("nested/leaf");
    store::ensure_private_dir(&nested).unwrap();
    assert_eq!(
        fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let shared = root.join("shared");
    fs::create_dir_all(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let child = shared.join("child");
    store::ensure_private_dir(&child).unwrap();
    assert_eq!(
        fs::metadata(&shared).unwrap().permissions().mode() & 0o7777,
        0o1777,
        "sticky shared parent must not be chmodded"
    );
    assert_eq!(
        fs::metadata(&child).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let ordinary = root.join("ordinary");
    fs::create_dir_all(&ordinary).unwrap();
    fs::set_permissions(&ordinary, fs::Permissions::from_mode(0o755)).unwrap();
    let created = ordinary.join("nested/private");
    store::ensure_private_dir(&created).unwrap();
    assert_eq!(
        fs::metadata(&ordinary).unwrap().permissions().mode() & 0o777,
        0o755,
        "ordinary owner ancestor must not be chmodded"
    );
    assert_eq!(
        fs::metadata(ordinary.join("nested"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&created).unwrap().permissions().mode() & 0o777,
        0o700
    );
    cleanup(&root);
}
