#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap observation fixtures and temp roots"
    )
)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use stage_core::durable;
use stage_platform::{store, unix};

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
}

fn boundaries<T>(body: impl FnOnce() -> T) -> (T, Vec<String>) {
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = recorded.clone();
    let value = durable::with_observer(
        Some(Arc::new(
            move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                sink.lock().unwrap().push(boundary.to_owned());
            },
        )),
        body,
    );
    let events = recorded.lock().unwrap().clone();
    (value, events)
}

fn one_write<T>(expected: &str, body: impl FnOnce() -> T) -> T {
    let (value, observed) = boundaries(body);
    assert_eq!(
        observed,
        vec![expected.to_owned()],
        "primitive must observe exactly once on its durable boundary"
    );
    value
}

#[test]
fn every_public_durable_primitive_observes_once_per_successful_write() {
    let root = temp_root("store");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let parent = root.join("existing");
    fs::create_dir_all(&parent).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let new_dir = root.join("new-private");
    let (_, observed) = boundaries(|| store::ensure_private_dir(&new_dir).unwrap());
    assert_eq!(observed, vec![String::from("store.ensure_private_dir")]);
    assert_eq!(
        fs::metadata(&new_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let (_, observed) = boundaries(|| store::ensure_private_dir(&new_dir).unwrap());
    assert!(
        observed.is_empty(),
        "existing directory must not re-observe"
    );

    let atomic_private = parent.join("private.json");
    one_write("store.write_atomic_private", || {
        store::write_atomic_private(&atomic_private, b"{}\n", 0o600).unwrap()
    });
    let atomic_user = parent.join("user.json");
    one_write("store.write_atomic_user", || {
        store::write_atomic_user(&atomic_user, b"{}\n").unwrap()
    });
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    let trusted = parent.join("trusted.json");
    one_write("store.write_atomic_trusted_file", || {
        store::write_atomic_trusted_file(
            &trusted,
            b"{}\n",
            store::TrustedFileSpec {
                uid: nix::unistd::geteuid().as_raw(),
                gid: nix::unistd::getegid().as_raw(),
                mode: 0o444,
            },
            nix::unistd::geteuid().as_raw(),
        )
        .unwrap()
    });
    fs::write(parent.join(".trusted.json.stage-tmp-1-2-3"), b"x").unwrap();
    let euid = nix::unistd::geteuid().as_raw();
    one_write("store.remove_stale_trusted_temps", || {
        let removed = store::remove_stale_trusted_temps(&parent, euid, euid).unwrap();
        assert_eq!(removed.len(), 1);
    });
    let (_, observed) =
        boundaries(|| store::remove_stale_trusted_temps(&parent, euid, euid).unwrap());
    assert!(observed.is_empty(), "nothing removed must not observe");
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let appended = parent.join("append.jsonl");
    one_write("store.append_bytes_private", || {
        store::append_bytes_private(&appended, b"{}\n", 0o600).unwrap()
    });
    one_write("store.sync_file", || store::sync_file(&appended).unwrap());
    let renamed = parent.join("renamed.jsonl");
    one_write("store.rename_file", || {
        store::rename_file(&appended, &renamed).unwrap()
    });
    one_write("store.truncate_file", || {
        store::truncate_file(&renamed, 2).unwrap()
    });
    one_write("store.remove_file", || {
        store::remove_file_if_exists(&renamed).unwrap()
    });
    let (_, observed) = boundaries(|| store::remove_file_if_exists(&renamed).unwrap());
    assert!(observed.is_empty(), "missing file removal must not observe");

    let removed_dir = parent.join("gone");
    fs::create_dir_all(&removed_dir).unwrap();
    one_write("store.remove_dir_all", || {
        store::remove_dir_all_if_exists(&removed_dir).unwrap()
    });
    let (_, observed) = boundaries(|| store::remove_dir_all_if_exists(&removed_dir).unwrap());
    assert!(
        observed.is_empty(),
        "missing directory removal must not observe"
    );

    let lock_path = parent.join("store.lock");
    fs::write(&lock_path, b"").unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
    one_write("store.lock_exclusive", || {
        let guard = store::lock_exclusive(&lock_path).unwrap();
        drop(guard);
    });
    one_write("store.lock_shared", || {
        let guard = store::lock_shared(&lock_path).unwrap();
        drop(guard);
    });
    one_write("store.try_lock_exclusive", || {
        let guard = store::try_lock_exclusive(&lock_path).unwrap();
        assert!(guard.is_some());
        drop(guard);
    });

    one_write("unix.set_file_permissions", || {
        unix::set_file_permissions(&atomic_private, 0o600).unwrap()
    });

    let sealed_path = parent.join("bundle.json");
    let (_, observed) =
        boundaries(|| stage_core::evidence_v2::write_atomic(&sealed_path, b"{}\n").unwrap());
    assert_eq!(
        observed,
        vec![String::from("evidence.write_atomic.bundle.json")],
        "evidence write must observe one durable boundary"
    );
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn journal_append_synced_emits_each_boundary_once() {
    use stage_engine::journal::{Journal, JournalEntry, JournalEvent};
    let root = temp_root("journal");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.join("journal.jsonl");
    let journal = Journal::new(&path);
    let entry = JournalEntry::new(
        100,
        "op-1",
        JournalEvent::Phase {
            phase: String::from("execute"),
        },
    );
    let trap = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (_, observed) = boundaries(|| journal.append_synced(&entry).unwrap());
        for expected in [
            "store.lock_exclusive",
            "store.append_bytes_private",
            "store.sync_file",
            "journal.append",
            "journal.sync",
            "journal.append_synced.phase.execute",
        ] {
            let count = observed.iter().filter(|item| *item == expected).count();
            assert_eq!(
                count, 1,
                "boundary {expected} observed {count} times: {observed:?}"
            );
        }
        observed
    }));
    trap.expect("journal boundary counts");
    stage_testkit::cleanup_temp_root(&root);
}
