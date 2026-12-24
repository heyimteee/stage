#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use stage_platform::secure_fs;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_root(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "stage-secure-fs-{}-{}-{name}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir(&path).expect("create temp root");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("chmod root");
    path
}

fn cleanup(root: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test cleanup is best effort"
    )]
    let _ = std::fs::remove_dir_all(root);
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
    assert!(error.message.contains("File exists"), "{error:?}");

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
