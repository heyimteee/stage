#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use stage_core::error::ErrorCode;
use stage_engine::locks::{HostLease, StageLock};
use stage_engine::platform::ProcessProbe;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct Probe;

impl ProcessProbe for Probe {
    fn alive(&self, _pid: u32) -> bool {
        true
    }
}

fn temp_root(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!(
        "stage-locks-{name}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    root
}

#[test]
fn lock_holder_child_helper() {
    let Ok(path) = std::env::var("STAGE_LOCK_CHILD_PATH") else {
        return;
    };
    let ready = PathBuf::from(std::env::var("STAGE_LOCK_CHILD_READY").unwrap());
    let stop = PathBuf::from(std::env::var("STAGE_LOCK_CHILD_STOP").unwrap());
    let probe = Probe;
    let lease = HostLease::new(PathBuf::from(&path).join("host.lease.json"));
    lease
        .acquire("child:op-1", "op-1", "demo", "stage.test", 60, 100, &probe)
        .unwrap();
    let lock = StageLock::new(Path::new(&path), "demo").unwrap();
    lock.acquire("child:op-1", "op-1", std::process::id(), 100, &probe)
        .unwrap();
    fs::write(&ready, b"ready\n").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !stop.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    lock.release("child:op-1", "op-1").unwrap();
    lease.release("child:op-1", "op-1").unwrap();
}

#[test]
fn cross_process_lock_contention_and_holder_probe() {
    let root = temp_root("cross-process");
    let ready = root.join("ready");
    let stop = root.join("stop");
    let exe = std::env::current_exe().unwrap();
    let mut child = std::process::Command::new(exe)
        .arg("--exact")
        .arg("lock_holder_child_helper")
        .arg("--nocapture")
        .env("STAGE_LOCK_CHILD_PATH", &root)
        .env("STAGE_LOCK_CHILD_READY", &ready)
        .env("STAGE_LOCK_CHILD_STOP", &stop)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !ready.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(ready.exists(), "child did not acquire locks");
    let probe = Probe;
    let lease = HostLease::new(root.join("host.lease.json"));
    let status = lease.status(100).unwrap().expect("child lease visible");
    assert_eq!(status.op_id, "op-1");
    let conflict = lease
        .acquire("parent:op-2", "op-2", "demo", "stage.test", 60, 100, &probe)
        .unwrap_err();
    assert_eq!(conflict.code, ErrorCode::PolicyLeaseConflict);
    let lock = StageLock::new(&root, "demo").unwrap();
    let holder = lock.holder().unwrap().expect("child lock visible");
    assert_eq!(holder.op_id, "op-1");
    let busy = lock
        .acquire("parent:op-2", "op-2", 9999, 100, &probe)
        .unwrap_err();
    assert_eq!(busy.code, ErrorCode::DaemonBusy);
    fs::write(&stop, b"stop\n").unwrap();
    let status = child.wait().unwrap();
    assert!(status.success());
    assert!(lease.status(101).unwrap().is_none());
    assert!(lock.holder().unwrap().is_none());
    let _ignored = fs::remove_dir_all(&root);
}
