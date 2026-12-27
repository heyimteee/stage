#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap lock fixtures and temp roots"
    )
)]

use serde_json::Value;
use stage_core::error::{ErrorClass, ErrorCode, StageError};
use stage_engine::locks::{HostLease, LockHolder, StageLock};
use stage_engine::platform::ProcessProbe;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

#[derive(Default)]
struct Probe {
    dead: Mutex<Vec<u32>>,
}

impl Probe {
    fn mark_dead(&self, pid: u32) {
        self.dead.lock().unwrap().push(pid);
    }
}

impl ProcessProbe for Probe {
    fn alive(&self, pid: u32) -> Result<bool, StageError> {
        Ok(!self.dead.lock().unwrap().contains(&pid))
    }
}

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
}

fn create_private_dir(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn cleanup(root: &Path) {
    let _ignored = fs::remove_dir_all(root);
}

#[test]
fn host_lease_conflict_reports_holder_and_releases_only_for_owner() {
    let root = temp_root("host");
    let path = root.join("host.lease.json");
    let lease = HostLease::new(&path);
    let probe = Probe::default();
    let held = lease
        .acquire(
            "alpha:op-1",
            "op-1",
            "alpha",
            "stage.test",
            60,
            1000,
            &probe,
        )
        .unwrap();
    assert_eq!(held.owner, "alpha:op-1");
    assert_eq!(held.scope, "host");
    assert_eq!(held.expires_at_unix, 1060);
    assert_eq!(lease.status(1001).unwrap().unwrap().op_id, "op-1");
    let saved: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(saved["schema_version"], 1);
    assert_eq!(saved["owner"], "alpha:op-1");
    assert_eq!(saved["pid"], std::process::id());

    let error = lease
        .acquire("beta:op-2", "op-2", "beta", "stage.test", 60, 1001, &probe)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyLeaseConflict);
    assert_eq!(error.class, ErrorClass::PolicyRefusal);
    assert_eq!(error.exit_code_hint(), 97);
    assert_eq!(error.details["holder"]["owner"], "alpha:op-1");
    assert_eq!(error.details["holder"]["expires_at_unix"], 1060);
    assert_eq!(error.details["holder"]["reason"], "stage.test");
    assert!(!error.retryable);

    let error = lease.release("beta:op-2", "op-2").unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyLeaseOwnerMismatch);
    assert!(path.is_file());

    lease
        .acquire(
            "alpha:op-1",
            "op-1",
            "alpha",
            "stage.test",
            120,
            1030,
            &probe,
        )
        .unwrap();
    let renewed = lease.status(1030).unwrap().unwrap();
    assert_eq!(renewed.acquired_at_unix, 1000);
    assert_eq!(renewed.expires_at_unix, 1150);

    lease.release("alpha:op-1", "op-1").unwrap();
    assert!(!path.exists());
    lease.release("alpha:op-1", "op-1").unwrap();
    cleanup(&root);
}

#[test]
fn live_flock_conflicts_regardless_of_ttl_and_released_flock_takes_over_stale_record() {
    let root = temp_root("expiry");
    let path = root.join("host.lease.json");
    let lease = HostLease::new(&path);
    let probe = Probe::default();
    lease
        .acquire("alpha:op-1", "op-1", "alpha", "reason", 10, 100, &probe)
        .unwrap();
    let challenger = HostLease::new(&path);
    let error = challenger
        .acquire("beta:op-2", "op-2", "beta", "reason", 10, 200, &probe)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyLeaseConflict);
    assert_eq!(error.details["reason"], "lease_active");
    assert_eq!(error.details["holder"]["owner"], "alpha:op-1");
    assert_eq!(error.details["holder"]["op_id"], "op-1");
    assert_eq!(error.details["holder"]["expires_at_unix"], 110);
    lease.release("alpha:op-1", "op-1").unwrap();

    // The claim flock is the liveness source: once it is released, the retained
    // same-process/same-pid holder record is stale even before its TTL expires.
    lease
        .acquire("alpha:op-1", "op-1", "alpha", "reason", 600, 100, &probe)
        .unwrap();
    let stale_record = fs::read_to_string(&path).unwrap();
    drop(lease);
    fs::write(&path, &stale_record).unwrap();
    let next = HostLease::new(&path);
    let acquired = next
        .acquire("beta:op-2", "op-2", "beta", "reason", 600, 101, &probe)
        .expect("stale holder record must not block acquisition after flock release");
    assert_eq!(acquired.owner, "beta:op-2");
    assert_eq!(acquired.acquired_at_unix, 101);
    assert_eq!(acquired.pid, std::process::id());
    next.release("beta:op-2", "op-2").unwrap();
    cleanup(&root);
}

#[test]
fn stale_holder_with_recorded_live_unrelated_pid_is_reclaimed_when_flock_free() {
    let root = temp_root("pid-reuse");
    let path = root.join("host.lease.json");
    let mut unrelated = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn unrelated live process");
    let stale = serde_json::json!({
        "schema_version": 1,
        "owner": "stale:op-old",
        "op_id": "op-old",
        "stage": "demo",
        "scope": "host",
        "reason": "stage.test",
        "pid": unrelated.id(),
        "acquired_at_unix": 1,
        "expires_at_unix": 4_102_444_800_u64,
    });
    fs::write(&path, serde_json::to_string(&stale).unwrap()).unwrap();
    let probe = Probe::default();
    let lease = HostLease::new(&path);
    let acquired = lease
        .acquire("beta:op-2", "op-2", "beta", "reason", 60, 100, &probe)
        .expect("live unrelated recorded pid must not block acquisition when flock is free");
    assert_eq!(acquired.owner, "beta:op-2");
    assert_eq!(acquired.acquired_at_unix, 100);
    lease.release("beta:op-2", "op-2").unwrap();
    let _ignored = unrelated.kill();
    let _ignored = unrelated.wait();
    cleanup(&root);
}

#[test]
fn stage_and_workspace_locks_reject_live_holder_and_reclaim_dead_holder() {
    let root = temp_root("stage");
    let probe = Probe::default();
    let lock = StageLock::new(&root, "demo").unwrap();
    assert_eq!(lock.path(), root.join("locks/stage-demo.lock"));
    let holder: LockHolder = lock.acquire("op-1", "op-1", 4242, 500, &probe).unwrap();
    assert_eq!(holder.pid, 4242);
    assert_eq!(holder.name, "stage-demo");
    let error = lock.acquire("op-2", "op-2", 5252, 501, &probe).unwrap_err();
    assert_eq!(error.code, ErrorCode::DaemonBusy);
    assert_eq!(error.details["holder"]["pid"], 4242);
    assert_eq!(error.details["holder"]["op_id"], "op-1");
    let reused = lock.acquire("op-1", "op-1", 4242, 502, &probe).unwrap();
    assert_eq!(reused.pid, 4242);
    let wrong = lock.release("op-2", "op-2").unwrap_err();
    assert_eq!(wrong.code, ErrorCode::PolicyLeaseOwnerMismatch);
    lock.release("op-1", "op-1").unwrap();
    assert!(lock.path().exists());
    assert!(lock.holder().unwrap().is_none());

    // A crash leaves the lock file with stale holder metadata but the kernel
    // releases the advisory lock; the next owner must reclaim without waiting.
    let stale = serde_json::json!({
        "schema_version": 1,
        "name": "stage-demo",
        "owner": "op-3",
        "op_id": "op-3",
        "pid": 7777,
        "acquired_at_unix": 600
    });
    fs::write(lock.path(), serde_json::to_string(&stale).unwrap()).unwrap();
    probe.mark_dead(7777);
    let reclaimed = lock.acquire("op-4", "op-4", 8888, 601, &probe).unwrap();
    assert_eq!(reclaimed.op_id, "op-4");
    assert_eq!(reclaimed.pid, 8888);
    let conflict = lock.acquire("op-5", "op-5", 9999, 602, &probe).unwrap_err();
    assert_eq!(conflict.code, ErrorCode::DaemonBusy);
    lock.release("op-4", "op-4").unwrap();
    assert!(lock.holder().unwrap().is_none());
    let workspace = StageLock::workspace(&root, "demo").unwrap();
    assert_eq!(workspace.path(), root.join("locks/workspace-demo.lock"));
    assert!(StageLock::new(&root, "../escape").is_err());
    workspace
        .acquire("op-4", "op-4", 8888, 603, &probe)
        .unwrap();
    workspace.release("op-4", "op-4").unwrap();
    assert!(workspace.holder().unwrap().is_none());
    cleanup(&root);
}

trait ExitHint {
    fn exit_code_hint(&self) -> u8;
}

impl ExitHint for stage_core::error::StageError {
    fn exit_code_hint(&self) -> u8 {
        self.code.exit()
    }
}

#[test]
fn corrupt_or_torn_lock_metadata_never_wedges_acquire() {
    let root = temp_root("torn");
    let probe = Probe::default();
    let host_path = root.join("host.lease.json");
    fs::write(&host_path, "{\"schema_version\":1,\"owner\":").unwrap();
    let lease = HostLease::new(&host_path);
    let acquired = lease
        .acquire("alpha:op-1", "op-1", "alpha", "stage.test", 60, 100, &probe)
        .expect("corrupt lease metadata must be reclaimed when flock is free");
    assert_eq!(acquired.owner, "alpha:op-1");
    assert_eq!(lease.status(100).unwrap().unwrap().owner, "alpha:op-1");
    lease.release("alpha:op-1", "op-1").unwrap();

    let lock = StageLock::new(&root, "demo").unwrap();
    create_private_dir(lock.path().parent().unwrap());
    fs::write(lock.path(), "{\"schema_version\":1,").unwrap();
    let holder = lock
        .acquire("op-1", "op-1", 4242, 100, &probe)
        .expect("corrupt stage lock must be reclaimed when flock is free");
    assert_eq!(holder.op_id, "op-1");
    lock.release("op-1", "op-1").unwrap();
    cleanup(&root);
}

#[test]
fn concurrent_host_lease_and_stage_lock_acquire_have_single_winner() {
    use std::sync::{Arc, Barrier};
    let root = temp_root("concurrent");
    let probe = Arc::new(Probe::default());
    let host_path = root.join("host.lease.json");
    let contenders = 8usize;
    let barrier = Arc::new(Barrier::new(contenders));
    let release = Arc::new(Barrier::new(2));
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut handles = Vec::new();
    for index in 0..contenders {
        let path = host_path.clone();
        let barrier = barrier.clone();
        let release = release.clone();
        let probe = probe.clone();
        let sender = sender.clone();
        handles.push(std::thread::spawn(move || {
            let lease = HostLease::new(&path);
            barrier.wait();
            let owner = format!("owner-{index}:op-{index}");
            let result = lease.acquire(
                &owner,
                &format!("op-{index}"),
                "alpha",
                "stage.test",
                60,
                100,
                probe.as_ref(),
            );
            match result {
                Ok(holder) => {
                    sender.send(Ok(holder.owner.clone())).unwrap();
                    release.wait();
                    lease.release(&holder.owner, &holder.op_id).unwrap();
                }
                Err(error) => {
                    sender.send(Err(error.code)).unwrap();
                }
            }
        }));
    }
    drop(sender);
    let results: Vec<_> = (0..contenders).map(|_| receiver.recv().unwrap()).collect();
    release.wait();
    for handle in handles {
        handle.join().unwrap();
    }
    let winners = results.iter().filter(|result| result.is_ok()).count();
    let conflicts = results
        .iter()
        .filter(|result| **result == Err(ErrorCode::PolicyLeaseConflict))
        .count();
    assert_eq!(winners, 1, "{results:?}");
    assert_eq!(conflicts, contenders - 1, "{results:?}");
    assert!(!host_path.exists());

    let stage_root = root.to_path_buf();
    let barrier = Arc::new(Barrier::new(contenders));
    let release = Arc::new(Barrier::new(2));
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut handles = Vec::new();
    for index in 0..contenders {
        let root = stage_root.clone();
        let barrier = barrier.clone();
        let release = release.clone();
        let probe = probe.clone();
        let sender = sender.clone();
        handles.push(std::thread::spawn(move || {
            let lock = StageLock::new(&root, "demo").unwrap();
            barrier.wait();
            let result = lock.acquire(
                &format!("op-{index}"),
                &format!("op-{index}"),
                5000 + index as u32,
                100,
                probe.as_ref(),
            );
            match result {
                Ok(holder) => {
                    sender.send(Ok(holder.op_id.clone())).unwrap();
                    release.wait();
                    lock.release(&holder.owner, &holder.op_id).unwrap();
                }
                Err(error) => {
                    sender.send(Err(error.code)).unwrap();
                }
            }
        }));
    }
    drop(sender);
    let results: Vec<_> = (0..contenders).map(|_| receiver.recv().unwrap()).collect();
    release.wait();
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(
        results.iter().filter(|result| result.is_ok()).count(),
        1,
        "{results:?}"
    );
    assert_eq!(
        results
            .iter()
            .filter(|result| **result == Err(ErrorCode::DaemonBusy))
            .count(),
        contenders - 1,
        "{results:?}"
    );
    let lock = StageLock::new(&root, "demo").unwrap();
    assert!(lock.holder().unwrap().is_none());
    cleanup(&root);
}

#[test]
fn status_and_holder_probe_live_flock_not_stale_metadata() {
    let root = temp_root("stale-probe");
    let host_path = root.join("host.lease.json");
    let lease = HostLease::new(&host_path);
    let probe = Probe::default();
    lease
        .acquire("alpha:op-1", "op-1", "alpha", "stage.test", 60, 100, &probe)
        .unwrap();
    assert!(lease.status(100).unwrap().is_some());
    // Simulate a crashed process: metadata remains, kernel claim is gone.
    let metadata = fs::read_to_string(&host_path).unwrap();
    drop(lease);
    fs::write(&host_path, &metadata).unwrap();
    let crashed = HostLease::new(&host_path);
    assert!(crashed.status(100).unwrap().is_none());
    assert!(!crashed.claim_held().unwrap());

    let lock = StageLock::new(&root, "demo").unwrap();
    let held = lock.acquire("op-1", "op-1", 4242, 100, &probe).unwrap();
    assert_eq!(lock.holder().unwrap().unwrap().op_id, held.op_id);
    let lock_path = lock.path().to_path_buf();
    let lock_text = fs::read_to_string(&lock_path).unwrap();
    drop(lock);
    fs::write(&lock_path, lock_text).unwrap();
    let crashed_lock = StageLock::new(&root, "demo").unwrap();
    assert!(crashed_lock.holder().unwrap().is_none());
    cleanup(&root);
}

#[test]
fn filesystem_locality_uses_mountinfo_and_mount_flag_fixtures() {
    use stage_engine::locks::{
        classify_linux_mountinfo, classify_macos_mount_table, ensure_local_filesystem,
        FilesystemLocality,
    };
    let root = temp_root("fs");
    ensure_local_filesystem(&root).unwrap();
    let linux = concat!(
        "36 35 98:0 / / rw,relatime - overlay overlay rw\n",
        "40 36 0:32 / /tmp rw - tmpfs tmpfs rw\n",
        "41 36 0:33 / /mnt/share rw - nfs4 server:/share rw\n",
        "42 36 0:34 / /mnt/cifs rw - cifs //server/share rw\n",
        "43 36 0:35 / /mnt/fuse rw - fuse.sshfs sshfs rw\n",
        "44 36 0:36 / /mnt/auto rw - autofs autofs rw\n",
        "45 36 0:37 / /mnt/smb rw - smb3 //server/share rw\n",
        "46 36 0:38 / /mnt/my\\040share rw - ext4 /dev/sdb1 rw\n",
        "47 36 0:39 / /mnt/weird rw - mysteryfs src rw\n"
    );
    assert_eq!(
        classify_linux_mountinfo(linux, "/tmp/run")
            .unwrap()
            .locality,
        FilesystemLocality::Local
    );
    assert_eq!(
        classify_linux_mountinfo(linux, "/mnt/my share/file")
            .unwrap()
            .locality,
        FilesystemLocality::Local
    );
    for path in [
        "/mnt/share/file",
        "/mnt/cifs/file",
        "/mnt/fuse/file",
        "/mnt/auto/x",
        "/mnt/smb/file",
    ] {
        let classification = classify_linux_mountinfo(linux, path)
            .unwrap_or_else(|err| panic!("classification failed for {path}: {err}"));
        assert_eq!(
            classification.locality,
            FilesystemLocality::NonLocal,
            "path {path}: {classification:?}"
        );
    }
    assert!(classify_linux_mountinfo(linux, "/mnt/weird/x").is_err());
    let macos = concat!(
        "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n",
        "server:/share on /Volumes/share (nfs, nodev, nosuid, mounted by user)\n",
        "autofs on /System/Volumes/Data/automount (autofs, automounted, nobrowse)\n",
        "/dev/disk4s1 on /Volumes/USB (exfat, local, nodev, nosuid, noowners)\n"
    );
    for (path, expected) in [
        ("/tmp/file", FilesystemLocality::Local),
        ("/Volumes/USB/file", FilesystemLocality::Local),
        ("/Volumes/share/file", FilesystemLocality::NonLocal),
        (
            "/System/Volumes/Data/automount/user",
            FilesystemLocality::NonLocal,
        ),
    ] {
        assert_eq!(
            classify_macos_mount_table(macos, path).unwrap().locality,
            expected,
            "path {path}"
        );
    }
    cleanup(&root);
}

#[test]
fn child_inheriting_locked_fd_does_not_keep_lock_after_release() {
    let root = temp_root("child-dup");
    let probe = Probe::default();
    let host_path = root.join("host.lease.json");
    let lease = HostLease::new(&host_path);
    lease
        .acquire("alpha:op-1", "op-1", "alpha", "stage.test", 60, 100, &probe)
        .unwrap();
    let lock = StageLock::new(&root, "demo").unwrap();
    lock.acquire("op-1", "op-1", 1000, 100, &probe).unwrap();
    let lease_fd = lease.claim_handle().expect("lease claim handle");
    let lock_fd = lock.held_handle().expect("stage lock handle");
    let mut lease_child = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::from(lease_fd))
        .spawn()
        .unwrap();
    let mut lock_child = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::from(lock_fd))
        .spawn()
        .unwrap();
    lease.release("alpha:op-1", "op-1").unwrap();
    lock.release("op-1", "op-1").unwrap();
    let renewed = HostLease::new(&host_path);
    renewed
        .acquire("alpha:op-2", "op-2", "alpha", "stage.test", 60, 101, &probe)
        .expect(
            "released host lease must be immediately reacquirable while child holds inherited fd",
        );
    let relocked = StageLock::new(&root, "demo").unwrap();
    relocked.acquire("op-2", "op-2", 1001, 101, &probe).expect(
        "released stage lock must be immediately reacquirable while child holds inherited fd",
    );
    relocked.release("op-2", "op-2").unwrap();
    renewed.release("alpha:op-2", "op-2").unwrap();
    let _ignored = lease_child.kill();
    let _ignored = lease_child.wait();
    let _ignored = lock_child.kill();
    let _ignored = lock_child.wait();
    cleanup(&root);
}

#[test]
fn live_flock_without_metadata_is_reported_as_conflict_not_transient() {
    use std::fs::OpenOptions;
    let root = temp_root("unwritten-holder");
    let probe = Probe::default();
    let host_path = root.join("host.lease.json");
    let claim_path = root.join(".host.lease.json.lock");
    let claim_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&claim_path)
        .unwrap();
    claim_file.try_lock().unwrap();
    let started = std::time::Instant::now();
    let error = HostLease::new(&host_path)
        .acquire("alpha:op-1", "op-1", "alpha", "stage.test", 60, 100, &probe)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyLeaseConflict);
    assert!(started.elapsed() < std::time::Duration::from_millis(200));
    let _ignored = claim_file.unlock();

    let lock = StageLock::new(&root, "demo").unwrap();
    create_private_dir(lock.path().parent().unwrap());
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(lock.path())
        .unwrap();
    held.try_lock().unwrap();
    let error = lock.acquire("op-1", "op-1", 4242, 100, &probe).unwrap_err();
    assert_eq!(error.code, ErrorCode::DaemonBusy);
    assert_eq!(error.details["reason"], "lock_held_unreadable");
    let _ignored = held.unlock();
    cleanup(&root);
}

#[cfg(feature = "fault-injection")]
#[test]
fn unwind_during_lock_release_releases_locks_despite_inherited_fds() {
    use std::sync::Arc;

    let probe = Probe::default();

    let root = temp_root("unwind-stage-lock");
    let lock = StageLock::new(&root, "demo").unwrap();
    lock.acquire("op-1", "op-1", 4242, 100, &probe).unwrap();
    let inherited_lock_fd = lock.held_handle().expect("stage lock handle");
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "lock.clear_lock_file" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        stage_core::durable::with_observer(Some(hook), || {
            lock.release("op-1", "op-1").unwrap();
        });
    }));
    assert!(crashed.is_err(), "stage lock release should have unwound");
    let relocked = StageLock::new(&root, "demo").unwrap();
    relocked
        .acquire("op-2", "op-2", 4243, 101, &probe)
        .expect("stage lock must be reacquirable after unwind with inherited fd");
    relocked.release("op-2", "op-2").unwrap();
    drop(inherited_lock_fd);
    cleanup(&root);

    let root = temp_root("unwind-host-lease");
    let host_path = root.join("host.lease.json");
    let lease = HostLease::new(&host_path);
    lease
        .acquire("alpha:op-1", "op-1", "alpha", "stage.test", 60, 100, &probe)
        .unwrap();
    let inherited_lease_fd = lease.claim_handle().expect("host lease claim handle");
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "lock.remove_file_if_present" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        stage_core::durable::with_observer(Some(hook), || {
            lease.release("alpha:op-1", "op-1").unwrap();
        });
    }));
    assert!(crashed.is_err(), "host lease release should have unwound");
    let renewed = HostLease::new(&host_path);
    renewed
        .acquire("alpha:op-2", "op-2", "alpha", "stage.test", 60, 101, &probe)
        .expect("host lease must be reacquirable after unwind with inherited fd");
    renewed.release("alpha:op-2", "op-2").unwrap();
    drop(inherited_lease_fd);
    cleanup(&root);
}

#[test]
fn released_flock_marks_lease_and_lock_metadata_stale_for_inspection_and_reacquire() {
    let root = temp_root("own-pid-stale");
    let probe = Probe::default();
    let host_path = root.join("host.lease.json");
    let lease = HostLease::new(&host_path);
    lease
        .acquire(
            "alpha:op-1",
            "op-1",
            "alpha",
            "stage.test",
            600,
            100,
            &probe,
        )
        .unwrap();
    let lease_metadata = fs::read_to_string(&host_path).unwrap();
    drop(lease);
    fs::write(&host_path, &lease_metadata).unwrap();
    let refreshed = HostLease::new(&host_path);
    let inspection = refreshed.inspect().unwrap();
    assert!(inspection.holder_file_present);
    assert!(!inspection.claim_held);
    assert!(inspection.stale, "{inspection:?}");
    assert_eq!(inspection.holder.as_ref().unwrap().op_id, "op-1");
    let owner = refreshed
        .acquire("beta:op-2", "op-2", "beta", "stage.test", 600, 101, &probe)
        .expect("released flock must allow stale lease takeover without waiting for TTL");
    assert_eq!(owner.owner, "beta:op-2");
    refreshed.release("beta:op-2", "op-2").unwrap();

    let lock = StageLock::new(&root, "demo").unwrap();
    lock.acquire("op-1", "op-1", std::process::id(), 100, &probe)
        .unwrap();
    let lock_metadata = fs::read_to_string(lock.path()).unwrap();
    drop(lock);
    fs::write(root.join("locks/stage-demo.lock"), lock_metadata).unwrap();
    let inspections = stage_engine::locks::inspect_runtime_locks(&root).unwrap();
    let stale = inspections
        .iter()
        .find(|item| item.file == "stage-demo.lock")
        .expect("stage lock inspection");
    assert!(!stale.os_locked, "{stale:?}");
    assert!(stale.stale, "{stale:?}");
    assert_eq!(stale.holder.as_ref().unwrap().op_id, "op-1");
    let relocked = StageLock::new(&root, "demo").unwrap();
    relocked
        .acquire("op-2", "op-2", std::process::id(), 101, &probe)
        .expect("released flock must allow stale stage lock takeover");
    relocked.release("op-2", "op-2").unwrap();
    cleanup(&root);
}

#[test]
fn inspect_runtime_locks_reports_unreadable_directory_and_file_paths() {
    use std::os::unix::fs::PermissionsExt;
    let root = temp_root("inspect-unreadable");
    let locks = root.join("locks");
    fs::create_dir_all(&locks).unwrap();
    let path = locks.join("stage-demo.lock");
    fs::write(
        &path,
        r#"{"schema_version":1,"name":"stage-demo","owner":"owner:op","op_id":"op-1","pid":1,"acquired_at_unix":1}"#,
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let error = stage_engine::locks::inspect_runtime_locks(&root).unwrap_err();
    assert!(
        error.message.contains(&path.to_string_lossy().into_owned()),
        "{error:?}"
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&locks, fs::Permissions::from_mode(0o000)).unwrap();
    let error = stage_engine::locks::inspect_runtime_locks(&root).unwrap_err();
    assert!(
        error
            .message
            .contains(&locks.to_string_lossy().into_owned()),
        "{error:?}"
    );
    fs::set_permissions(&locks, fs::Permissions::from_mode(0o700)).unwrap();
    cleanup(&root);
}
