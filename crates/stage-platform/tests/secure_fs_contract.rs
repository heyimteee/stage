use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use stage_platform::secure_fs;

static SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
fn temp_root(name: &str) -> PathBuf {
    // Canonical base: on macOS temp_dir() is under the /var -> /private/var symlink, which the
    // no-follow primitives under test refuse.
    let base = std::fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
    let path = base.join(format!(
        "stage-secure-fs-{}-{}-{name}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir(&path).expect("create temp root");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("chmod root");
    path
}

fn cleanup(root: &Path) {
    if let Err(error) = std::fs::remove_dir_all(root) {
        eprintln!("test cleanup failed for {}: {error}", root.display());
    }
}

#[test]
fn private_dirs_reject_existing_fresh_paths_and_symlinked_components() {
    let root = temp_root("dirs");
    let uid = stage_platform::unix::current_uid().unwrap();
    let state = root.join("state");
    std::fs::create_dir(&state).expect("state");
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("chmod state");
    let quarantine = state.join("quarantine");
    secure_fs::ensure_private_dir(&quarantine, uid).expect("ensure quarantine");
    let (owner, mode, is_dir) = secure_fs::lstat_identity(&quarantine).expect("lstat quarantine");
    assert_eq!((owner, mode, is_dir), (uid, 0o700, true));
    secure_fs::ensure_private_dir(&quarantine, uid).expect("ensure idempotent");

    let fresh = quarantine.join("case-1");
    secure_fs::create_fresh_private_dir(&fresh, uid).expect("create fresh");
    let error =
        secure_fs::create_fresh_private_dir(&fresh, uid).expect_err("fresh refuses existing");
    assert!(error.message.contains("already exists"), "{error:?}");
    // Callers that must tell "lost the race" from a real failure get it as a value, not text.
    let second = quarantine.join("case-2");
    assert!(secure_fs::try_create_fresh_private_dir(&second, uid).expect("create case-2"));
    assert!(
        !secure_fs::try_create_fresh_private_dir(&second, uid).expect("existing is not an error")
    );

    let link = root.join("linked-state");
    symlink(&state, &link).expect("symlink dir");
    let error = secure_fs::open_dir_path_nofollow(&link.join("quarantine"))
        .expect_err("symlink component must be refused");
    assert!(
        error.message.contains("symlink") || error.message.contains("Not a directory"),
        "{error:?}"
    );
    cleanup(&root);
}

#[test]
fn private_dir_creation_enforces_the_ancestor_invariant_before_creating() {
    let root = temp_root("create-ancestors");
    let uid = stage_platform::unix::current_uid().unwrap();
    let shared = root.join("shared");
    let state = shared.join("state");
    std::fs::create_dir(&shared).unwrap();
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Group/other-writable and not sticky: another user could swap `state`.
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();

    let ensured = state.join("ensured");
    assert!(secure_fs::ensure_private_dir(&ensured, uid).is_err());
    assert!(
        !ensured.exists(),
        "ensure must not create under an writable ancestor"
    );
    let fresh = state.join("fresh");
    assert!(secure_fs::create_fresh_private_dir(&fresh, uid).is_err());
    assert!(
        !fresh.exists(),
        "create_fresh must not create under an writable ancestor"
    );
    let checked = state.join("checked");
    assert!(stage_platform::store::create_private_dir_checked(&checked, uid).is_err());
    assert!(
        !checked.exists(),
        "checked create must not create under an writable ancestor"
    );

    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();
    secure_fs::ensure_private_dir(&ensured, uid).unwrap();
    cleanup(&root);
}

#[test]
fn chown_tree_no_follow_never_follows_symlinks_and_refuses_hardlinks() {
    let root = temp_root("chown");
    let uid = stage_platform::unix::current_uid().unwrap();
    let target = root.join("outside-target");
    std::fs::write(&target, b"root target").expect("write target");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o4755))
        .expect("chmod target");
    let gid = std::fs::metadata(&target).expect("metadata target").gid();

    let tree = root.join("staging");
    std::fs::create_dir(&tree).expect("staging");
    std::fs::create_dir(tree.join("nested")).expect("nested");
    std::fs::write(tree.join("nested/file"), b"hello").expect("write file");
    symlink(&target, tree.join("link")).expect("symlink outside target");

    secure_fs::chown_tree_no_follow(&tree, uid, gid).expect("chown tree");
    let (owner, _, _) = secure_fs::lstat_identity(&tree).expect("lstat tree");
    assert_eq!(owner, uid);
    let target_mode = std::fs::metadata(&target)
        .expect("target metadata")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(
        target_mode, 0o4755,
        "chown walk must not follow the symlink to its target"
    );
    let link_meta = std::fs::symlink_metadata(tree.join("link")).expect("lstat link");
    assert!(link_meta.file_type().is_symlink());
    assert_eq!(
        link_meta.uid(),
        uid,
        "symlink itself may be lchowned without following"
    );

    secure_fs::chmod_dir_no_follow(&tree, 0o750).expect("chmod top dir");
    let tree_mode = std::fs::metadata(&tree)
        .expect("tree metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(tree_mode, 0o750);
    let nested_mode = std::fs::metadata(tree.join("nested"))
        .expect("nested metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_ne!(nested_mode, 0o750, "chmod must only set the top directory");

    let hard = root.join("hardlinked");
    std::fs::create_dir(&hard).expect("hard dir");
    std::fs::write(hard.join("file"), b"hard").expect("write hard");
    std::fs::hard_link(hard.join("file"), hard.join("second")).expect("hard link");
    let error = secure_fs::chown_tree_no_follow(&hard, uid, gid)
        .expect_err("hard-linked regular file must be refused");
    assert!(error.message.contains("hard-linked"), "{error:?}");
    assert!(error.message.contains("2 links"), "{error:?}");
    cleanup(&root);
}

#[test]
fn remove_tree_no_follow_unlinks_symlinks_without_following_and_renames_atomically() {
    let root = temp_root("remove");
    let outside_dir = root.join("outside-dir");
    std::fs::create_dir(&outside_dir).expect("outside dir");
    std::fs::write(outside_dir.join("keep"), b"keep").expect("write keep");

    let quarantine = root.join("quarantine");
    std::fs::create_dir(&quarantine).expect("quarantine");
    std::fs::create_dir(quarantine.join("dir")).expect("nested dir");
    std::fs::write(quarantine.join("dir/file"), b"old").expect("write old");
    symlink(&outside_dir, quarantine.join("link-to-outside")).expect("symlink outside dir");

    secure_fs::remove_tree_no_follow(&quarantine).expect("remove quarantine");
    assert!(!quarantine.exists(), "quarantine tree must be removed");
    assert_eq!(
        std::fs::read(outside_dir.join("keep")).expect("outside untouched"),
        b"keep"
    );

    let source = root.join("source");
    let dest = root.join("dest");
    std::fs::create_dir(&source).expect("source");
    std::fs::write(source.join("payload"), b"payload").expect("write source file");
    secure_fs::rename_path(&source, &dest).expect("rename");
    assert!(!source.exists());
    assert_eq!(
        std::fs::read(dest.join("payload")).expect("moved payload"),
        b"payload"
    );
    cleanup(&root);
}

#[test]
fn stale_cleanup_is_idempotent_and_restores_missing_home_from_quarantine() {
    let root = temp_root("recovery");
    let missing = root.join("missing-tree");
    secure_fs::remove_tree_if_exists_no_follow(&missing).expect("missing tree is no-op");

    let home = root.join("home");
    let quarantine_dir = root.join("quarantine-case");
    let quarantine_home = quarantine_dir.join("home");
    std::fs::create_dir(&quarantine_dir).expect("quarantine dir");
    std::fs::create_dir(&quarantine_home).expect("quarantine home");
    std::fs::write(quarantine_home.join("old"), b"old").expect("old file");
    secure_fs::restore_quarantined_home(&home, &quarantine_home).expect("restore home");
    assert_eq!(
        std::fs::read(home.join("old")).expect("restored file"),
        b"old"
    );
    assert!(!quarantine_home.exists());
    secure_fs::remove_tree_if_exists_no_follow(&quarantine_dir).expect("remove empty quarantine");
    assert!(!quarantine_dir.exists());

    // An existing live home is never overwritten by recovery.
    std::fs::write(home.join("new"), b"new").expect("new file");
    std::fs::create_dir(&quarantine_dir).expect("recreate quarantine dir");
    std::fs::create_dir(&quarantine_home).expect("stale quarantine home");
    std::fs::write(quarantine_home.join("stale"), b"stale").expect("stale file");
    secure_fs::restore_quarantined_home(&home, &quarantine_home).expect("no-op restore");
    assert_eq!(std::fs::read(home.join("new")).expect("live file"), b"new");
    assert!(!home.join("stale").exists());
    cleanup(&root);
}

#[test]
fn verify_same_device_accepts_same_directory_and_rejects_symlink_nodes() {
    let root = temp_root("same-device");
    let child = root.join("child");
    std::fs::create_dir(&child).expect("child dir");
    secure_fs::verify_same_device(&root, &root).expect("same dir is same device");
    secure_fs::verify_same_device(&root, &child).expect("child on same filesystem");
    let link = root.join("child-link");
    symlink(&child, &link).expect("symlink child");
    assert!(
        secure_fs::verify_same_device(&root, &link).is_err(),
        "symlink node must not pass same-device proof"
    );
    cleanup(&root);
}

#[test]
fn prepare_golden_home_uses_no_follow_fd_and_clears_xattrs() {
    let root = temp_root("golden-home");
    let uid = stage_platform::unix::current_uid().unwrap();
    let gid = std::fs::metadata(&root).expect("root metadata").gid();
    let parent = root.join("users");
    std::fs::create_dir(&parent).expect("users parent");
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))
        .expect("chmod parent");
    let home = parent.join("stageaccount");
    secure_fs::prepare_golden_home(&home, uid, gid, 0o750, "profile-hash")
        .expect("prepare golden home");
    let metadata = std::fs::metadata(&home).expect("home metadata");
    assert_eq!(metadata.uid(), uid);
    assert_eq!(metadata.gid(), gid);
    assert_eq!(metadata.mode() & 0o777, 0o750);
    assert!(metadata.is_dir());

    #[cfg(target_os = "linux")]
    {
        rustix::fs::setxattr(
            &home,
            "user.legacy",
            b"legacy",
            rustix::fs::XattrFlags::empty(),
        )
        .expect("set legacy xattr");
        secure_fs::prepare_golden_home(&home, uid, gid, 0o750, "profile-hash")
            .expect("reprepare golden home");
        let size = rustix::fs::listxattr_query(&home).expect("query xattrs");
        let mut names = vec![0u8; size];
        let len = rustix::fs::listxattr(&home, &mut names).expect("list xattrs");
        names.truncate(len);
        assert!(
            !names
                .split(|byte| *byte == 0)
                .any(|name| name == b"user.legacy"),
            "legacy xattr must be cleared on the directory fd: {names:?}"
        );
    }

    let target = root.join("real-target");
    std::fs::create_dir(&target).expect("target");
    let link = parent.join("symlinked-home");
    symlink(&target, &link).expect("symlink home");
    let error = secure_fs::prepare_golden_home(&link, uid, gid, 0o750, "profile-hash")
        .expect_err("symlink home must be refused");
    assert!(
        error.message.contains("symlink") || error.message.contains("real directory"),
        "{error:?}"
    );
    cleanup(&root);
}
