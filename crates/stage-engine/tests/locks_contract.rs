#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use stage_core::error::{ErrorClass, ErrorCode};
use stage_engine::locks::{HostLease, LockHolder, StageLock};
use stage_engine::platform::ProcessProbe;
use std::fs;
use std::path::{Path, PathBuf};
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
    fn alive(&self, pid: u32) -> bool {
        !self.dead.lock().unwrap().contains(&pid)
    }
}

fn temp_root(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("stage-locks-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    root
}

fn cleanup(root: &Path) {
    let _ = fs::remove_dir_all(root);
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
fn expired_lease_is_reclaimed_only_when_holder_process_is_dead() {
    let root = temp_root("expiry");
    let path = root.join("host.lease.json");
    let lease = HostLease::new(&path);
    let probe = Probe::default();
    lease
        .acquire("alpha:op-1", "op-1", "alpha", "reason", 10, 100, &probe)
        .unwrap();
    let error = lease
        .acquire("beta:op-2", "op-2", "beta", "reason", 10, 200, &probe)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyLeaseConflict);
    assert_eq!(error.details["reason"], "lease_expired_holder_alive");
    probe.mark_dead(std::process::id());
    let acquired = lease
        .acquire("beta:op-2", "op-2", "beta", "reason", 10, 200, &probe)
        .unwrap();
    assert_eq!(acquired.owner, "beta:op-2");
    assert_eq!(acquired.acquired_at_unix, 200);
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
    assert!(!lock.path().exists());

    lock.acquire("op-3", "op-3", 7777, 600, &probe).unwrap();
    let conflict = lock.acquire("op-4", "op-4", 8888, 601, &probe).unwrap_err();
    assert_eq!(conflict.code, ErrorCode::DaemonBusy);
    probe.mark_dead(7777);
    let reclaimed = lock.acquire("op-4", "op-4", 8888, 601, &probe).unwrap();
    assert_eq!(reclaimed.op_id, "op-4");
    assert_eq!(reclaimed.pid, 8888);
    let workspace = StageLock::workspace(&root, "demo").unwrap();
    assert_eq!(workspace.path(), root.join("locks/workspace-demo.lock"));
    assert!(StageLock::new(&root, "../escape").is_err());
    workspace
        .acquire("op-4", "op-4", 8888, 602, &probe)
        .unwrap();
    workspace.release("op-4", "op-4").unwrap();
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
