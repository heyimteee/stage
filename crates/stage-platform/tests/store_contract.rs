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
use std::path::Path;

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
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

#[test]
fn accepted_private_root_has_only_trusted_non_writable_ancestors() {
    let root = temp_root("ancestor-property");
    for sticky in [false, true] {
        for group in 0..=7u32 {
            for other in 0..=7u32 {
                let mode = 0o700 | (group << 3) | other | if sticky { 0o1000 } else { 0 };
                let parent = root.join(format!("p-{mode:04o}"));
                fs::create_dir_all(&parent).unwrap();
                fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
                let private = parent.join("private");
                let expected_ok = mode & 0o022 == 0 || sticky;
                let result = store::ensure_private_dir(&private);
                assert_eq!(
                    result.is_ok(),
                    expected_ok,
                    "mode {mode:04o} must satisfy ancestor invariant? {expected_ok}: {result:?}"
                );
                assert_eq!(
                    fs::metadata(&parent).unwrap().permissions().mode() & 0o7777,
                    mode,
                    "ancestor mode must never be changed"
                );
                if expected_ok {
                    assert_eq!(
                        fs::metadata(&private).unwrap().permissions().mode() & 0o777,
                        0o700
                    );
                    store::verify_private_dir(&private).unwrap();
                    let euid = stage_platform::unix::current_uid().unwrap();
                    for ancestor in private.ancestors().skip(1) {
                        let metadata = fs::symlink_metadata(ancestor).unwrap();
                        use std::os::unix::fs::MetadataExt;
                        let owner = metadata.uid();
                        let ancestor_mode = metadata.mode() & 0o7777;
                        assert!(
                            owner == 0 || owner == euid,
                            "ancestor {} owner uid {owner} must be root or euid {euid}",
                            ancestor.display()
                        );
                        assert!(
                            ancestor_mode & 0o022 == 0 || ancestor_mode & 0o1000 != 0,
                            "ancestor {} mode {ancestor_mode:04o} must be non-writable or sticky",
                            ancestor.display()
                        );
                    }
                } else {
                    assert!(result
                        .unwrap_err()
                        .message
                        .contains("write permission bits"));
                    assert!(!private.exists());
                }
                fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
                if private.exists() {
                    fs::remove_dir(&private).unwrap();
                }
                fs::remove_dir(&parent).unwrap();
            }
        }
    }
    cleanup(&root);
}

#[test]
fn real_layout_decisions_accept_xdg_home_and_sticky_tmp() {
    use std::os::unix::fs::MetadataExt;

    fn create_with_mode(path: &Path, mode: u32) {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o7777
    }

    let root = temp_root("real-layouts");
    let euid = stage_platform::unix::current_uid().unwrap();

    // Linux XDG_RUNTIME_DIR-style /run/user/<uid> 0700 under root-owned 0755 ancestors.
    let run = root.join("run");
    let run_user = run.join("user");
    let run_uid = run_user.join("501");
    create_with_mode(&run, 0o755);
    create_with_mode(&run_user, 0o755);
    create_with_mode(&run_uid, 0o700);
    assert!(store::private_ancestor_allowed(0, mode_of(&run), euid));
    assert!(store::private_ancestor_allowed(0, mode_of(&run_user), euid));
    assert!(store::private_dir_allowed(euid, mode_of(&run_uid), euid));
    store::verify_private_dir(&run_uid).unwrap();

    // Home directory 0755 owned by euid under a root-owned parent directory.
    let home_parent = root.join("home");
    let home = home_parent.join("alice");
    let local = home.join(".local");
    let state = local.join("state");
    let stage_dir = state.join("stage");
    create_with_mode(&home_parent, 0o755);
    create_with_mode(&home, 0o755);
    create_with_mode(&local, 0o755);
    create_with_mode(&state, 0o755);
    create_with_mode(&stage_dir, 0o700);
    assert!(store::private_ancestor_allowed(
        0,
        mode_of(&home_parent),
        euid
    ));
    assert!(store::private_ancestor_allowed(euid, mode_of(&home), euid));
    assert!(store::private_ancestor_allowed(euid, mode_of(&local), euid));
    assert!(store::private_ancestor_allowed(euid, mode_of(&state), euid));
    assert!(store::private_dir_allowed(euid, mode_of(&stage_dir), euid));
    store::verify_private_dir(&stage_dir).unwrap();

    // macOS-style sticky /private/tmp/stage-<uid> with a root-owned sticky shared parent.
    let tmp = root.join("private-tmp");
    let stage_uid = tmp.join("stage-501");
    create_with_mode(&tmp, 0o1777);
    create_with_mode(&stage_uid, 0o700);
    assert!(store::private_ancestor_allowed(0, mode_of(&tmp), euid));
    assert!(store::private_dir_allowed(euid, mode_of(&stage_uid), euid));
    store::verify_private_dir(&stage_uid).unwrap();

    assert!(!store::private_ancestor_allowed(euid, 0o775, euid));
    assert!(!store::private_ancestor_allowed(1, 0o1777, euid));
    assert!(!store::private_dir_allowed(euid, 0o755, euid));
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
fn checked_private_dir_walks_ancestors_for_existing_dirs() {
    let root = temp_root("checked-ancestors");
    let uid = stage_platform::unix::current_uid().unwrap();
    let shared = root.join("shared");
    let private = shared.join("private");
    fs::create_dir(&shared).unwrap();
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    // Non-sticky world-writable ancestor: another user could swap `private`.
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(
        store::create_private_dir_checked(&private, uid).is_err(),
        "existing dir under a non-sticky writable ancestor must be refused"
    );
    // Sticky is acceptable.
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    store::create_private_dir_checked(&private, uid).unwrap();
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

mod trusted_file {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn spec(mode: u32) -> store::TrustedFileSpec {
        store::TrustedFileSpec {
            uid: nix::unistd::geteuid().as_raw(),
            gid: nix::unistd::getegid().as_raw(),
            mode,
        }
    }

    fn euid() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    #[test]
    fn writes_into_a_public_0755_dir_with_target_mode_and_owner() {
        let root = temp_root("trusted-ok");
        let dir = root.join("etc");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let target = dir.join("drop-in");
        store::write_atomic_trusted_file(&target, b"one\n", spec(0o440), euid()).unwrap();
        store::write_atomic_trusted_file(&target, b"two\n", spec(0o444), euid()).unwrap();
        let meta = fs::metadata(&target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"two\n");
        assert_eq!(meta.mode() & 0o7777, 0o444);
        assert_eq!(meta.uid(), euid());
        let leftovers: Vec<_> = fs::read_dir(&dir).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "no temp file may remain");
        assert_eq!(
            fs::metadata(&dir).unwrap().mode() & 0o777,
            0o755,
            "the parent is never chmodded"
        );
        cleanup(&root);
    }

    #[test]
    fn refuses_a_group_or_other_writable_parent() {
        let root = temp_root("trusted-writable");
        for mode in [0o775, 0o757, 0o777] {
            let dir = root.join(format!("w{mode:o}"));
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            let error = store::write_atomic_trusted_file(&dir.join("f"), b"x", spec(0o444), euid())
                .unwrap_err();
            assert!(
                error.message.contains("no group/other write"),
                "{}",
                error.message
            );
            assert!(!dir.join("f").exists());
        }
        cleanup(&root);
    }

    #[test]
    fn refuses_a_parent_owned_by_someone_else() {
        let root = temp_root("trusted-owner");
        let dir = root.join("d");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let error = store::write_atomic_trusted_file(
            &dir.join("f"),
            b"x",
            spec(0o444),
            euid().wrapping_add(1),
        )
        .unwrap_err();
        assert!(!error.message.is_empty());
        assert!(!dir.join("f").exists());
        cleanup(&root);
    }

    #[test]
    fn a_symlink_at_the_final_name_is_replaced_not_followed() {
        let root = temp_root("trusted-final-link");
        let dir = root.join("d");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let victim = root.join("victim");
        fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("f")).unwrap();
        store::write_atomic_trusted_file(&dir.join("f"), b"new", spec(0o444), euid()).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(!fs::symlink_metadata(dir.join("f"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(dir.join("f")).unwrap(), b"new");
        cleanup(&root);
    }

    #[test]
    fn a_symlinked_parent_is_refused() {
        let root = temp_root("trusted-parent-link");
        let real = root.join("real");
        fs::create_dir_all(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let error = store::write_atomic_trusted_file(&link.join("f"), b"x", spec(0o444), euid())
            .unwrap_err();
        assert!(error.message.contains("symlink"), "{}", error.message);
        assert!(!real.join("f").exists());
        cleanup(&root);
    }

    #[test]
    fn special_mode_bits_and_missing_parents_are_refused() {
        let root = temp_root("trusted-bad");
        let dir = root.join("d");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            store::write_atomic_trusted_file(&dir.join("f"), b"x", spec(0o4755), euid()).is_err()
        );
        assert!(
            store::write_atomic_trusted_file(&dir.join("no/f"), b"x", spec(0o444), euid()).is_err()
        );
        assert!(
            store::write_atomic_trusted_file(Path::new("rel"), b"x", spec(0o444), euid()).is_err()
        );
        cleanup(&root);
    }

    #[test]
    fn stale_temps_are_removed_only_when_exact_regular_and_owned() {
        let root = temp_root("trusted-stale");
        let dir = root.join("d");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let stale = ".drop-in.stage-tmp-123-456789-7";
        fs::write(dir.join(stale), b"x").unwrap();
        let keep = [
            "drop-in",
            ".drop-in.stage-tmp-1-2",
            ".drop-in.stage-tmp-a-b-c",
            "drop-in.stage-tmp-1-2-3",
            ".stage-tmp-1-2-3",
            ".drop-in.stage-tmp-1-2-3-4",
        ];
        for name in keep {
            fs::write(dir.join(name), b"x").unwrap();
        }
        let victim = root.join("victim");
        fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(".link.stage-tmp-1-2-3")).unwrap();
        fs::create_dir(dir.join(".dir.stage-tmp-1-2-3")).unwrap();
        let removed = store::remove_stale_trusted_temps(&dir, euid(), euid()).unwrap();
        assert_eq!(removed, vec![stale.to_owned()]);
        for name in keep {
            assert!(dir.join(name).exists(), "{name} must stay");
        }
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(fs::symlink_metadata(dir.join(".link.stage-tmp-1-2-3")).is_ok());
        assert!(dir.join(".dir.stage-tmp-1-2-3").is_dir());
        cleanup(&root);
    }

    #[test]
    fn stale_temps_owned_by_someone_else_a_missing_dir_and_a_writable_dir_are_handled() {
        let root = temp_root("trusted-stale-edge");
        let dir = root.join("d");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(dir.join(".f.stage-tmp-1-2-3"), b"x").unwrap();
        let removed =
            store::remove_stale_trusted_temps(&dir, euid().wrapping_add(1), euid()).unwrap();
        assert!(
            removed.is_empty(),
            "a file owned by another uid is left alone"
        );
        assert!(
            store::remove_stale_trusted_temps(&root.join("none"), euid(), euid())
                .unwrap()
                .is_empty()
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(store::remove_stale_trusted_temps(&dir, euid(), euid()).is_err());
        cleanup(&root);
    }

    #[test]
    fn the_writers_own_temp_names_match_the_cleanup_pattern() {
        assert!(store::is_trusted_temp_name(&format!(
            ".stage-install.stage-tmp-{}-{}-{}",
            std::process::id(),
            1_700_000_000_123_456_789u128,
            4
        )));
    }
}
