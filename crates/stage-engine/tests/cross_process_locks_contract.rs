#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap temp roots and child process output"
    )
)]

use stage_core::error::{ErrorCode, StageError};
use stage_engine::locks::{HostLease, StageLock};
use stage_engine::platform::ProcessProbe;
use std::fs;
use std::path::{Path, PathBuf};

struct Probe;

impl ProcessProbe for Probe {
    fn alive(&self, _pid: u32) -> Result<bool, StageError> {
        Ok(true)
    }
}

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
}

#[test]
fn lock_holder_child_helper() {
    let Ok(path) = std::env::var("STAGE_LOCK_CHILD_PATH") else {
        return;
    };
    let probe = Probe;
    let lease = HostLease::new(PathBuf::from(&path).join("host.lease.json"));
    lease
        .acquire("child:op-1", "op-1", "demo", "stage.test", 60, 100, &probe)
        .unwrap();
    let lock = StageLock::new(Path::new(&path), "demo").unwrap();
    lock.acquire("child:op-1", "op-1", std::process::id(), 100, &probe)
        .unwrap();
    println!("LOCK_READY");
    let _ignored = std::io::Write::flush(&mut std::io::stdout());
    let mut line = String::new();
    let _ignored = std::io::stdin().read_line(&mut line);
    lock.release("child:op-1", "op-1").unwrap();
    lease.release("child:op-1", "op-1").unwrap();
}

#[test]
fn cross_process_lock_contention_and_holder_probe() {
    use std::io::{BufRead, BufReader, Write};
    let root = temp_root("cross-process");
    let exe = std::env::current_exe().unwrap();
    let mut child = std::process::Command::new(exe)
        .arg("--exact")
        .arg("lock_holder_child_helper")
        .arg("--nocapture")
        .env("STAGE_LOCK_CHILD_PATH", &root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut child_stdin = child.stdin.take().unwrap();
    let child_stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(child_stdout);
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line).unwrap();
        assert!(read > 0, "child exited before acquiring locks");
        if line.trim() == "LOCK_READY" {
            break;
        }
    }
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
    writeln!(child_stdin, "stop").unwrap();
    child_stdin.flush().unwrap();
    drop(child_stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
    assert!(lease.status(101).unwrap().is_none());
    assert!(lock.holder().unwrap().is_none());
    let _ignored = fs::remove_dir_all(&root);
}
