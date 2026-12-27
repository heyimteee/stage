use stage_core::error::{ErrorCode, Phase, StageError};
use stage_engine::platform::{ProcessProbe, SystemProcessProbe};
use stage_engine::supervisor::{ProcessKind, ProcessLedger, ProcessLedgerRecord};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

type TestResult = Result<(), Box<dyn Error>>;

fn spawn_sleep(seconds: &str) -> Result<Child, Box<dyn Error>> {
    Ok(Command::new("/bin/sleep").arg(seconds).spawn()?)
}

fn write_script(root: &Path, name: &str, body: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = root.join(name);
    fs::write(&path, body)?;
    let mut permissions = fs::metadata(&path)?.permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&path, permissions)?;
    Ok(path)
}

fn record(pid: u32, pgid: u32, identity: Option<String>) -> ProcessLedgerRecord {
    ProcessLedgerRecord {
        schema_version: 1,
        ts_unix: 100,
        event: String::from("started"),
        kind: ProcessKind::Job,
        pid,
        pgid,
        start_identity: identity,
        argv_hash: String::from("sha256:test"),
        owner_op: String::from("op-1"),
        stage: String::from("demo"),
        run_id: String::from("run-test"),
        outcome: None,
    }
}

struct ErrorProbe;

impl ProcessProbe for ErrorProbe {
    fn alive(&self, _pid: u32) -> Result<bool, StageError> {
        Err(StageError::new(
            ErrorCode::HostIoError,
            Phase::Execute,
            "probe unavailable",
        ))
    }
}

struct LiveThenErrorProbe {
    calls: AtomicUsize,
}

impl ProcessProbe for LiveThenErrorProbe {
    fn alive(&self, _pid: u32) -> Result<bool, StageError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if call < 2 {
            Ok(true)
        } else {
            Err(StageError::new(
                ErrorCode::HostIoError,
                Phase::Execute,
                "probe unavailable",
            ))
        }
    }

    fn start_identity(&self, pid: u32) -> Option<String> {
        SystemProcessProbe.start_identity(pid)
    }
}

#[test]
fn alive_rejects_non_positive_and_out_of_range_pids() -> TestResult {
    let probe = SystemProcessProbe;
    let out_of_range = u32::try_from(i32::MAX)? + 1;
    for pid in [0, out_of_range, u32::MAX] {
        let result = probe.alive(pid);
        assert!(
            result.is_err(),
            "pid {pid} must be rejected, never Ok(false): {result:?}"
        );
        let error = result.err().ok_or("missing probe error")?;
        assert_eq!(error.code, ErrorCode::HostIoError, "pid {pid}");
    }
    Ok(())
}

#[test]
fn alive_live_child_then_dead_after_wait() -> TestResult {
    let probe = SystemProcessProbe;
    let mut child = spawn_sleep("30")?;
    let pid = child.id();
    assert_eq!(probe.alive(pid), Ok(true), "live child {pid}");
    child.kill()?;
    child.wait()?;
    assert_eq!(probe.alive(pid), Ok(false), "reaped child {pid}");
    Ok(())
}

fn probe_in_child(pid: u32, expected_live: bool, path: &Path) -> TestResult {
    let exe = std::env::current_exe()?;
    let output = Command::new(exe)
        .arg("--exact")
        .arg("alive_probe_under_restricted_path_helper")
        .arg("--nocapture")
        .env("PROBE_CONTRACT_CHILD_PID", pid.to_string())
        .env(
            "PROBE_CONTRACT_EXPECT_LIVE",
            if expected_live { "1" } else { "0" },
        )
        .env("PATH", path)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "probe helper failed (status {:?}): stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}

#[test]
fn alive_probe_under_restricted_path_helper() -> TestResult {
    let pid_text = match std::env::var("PROBE_CONTRACT_CHILD_PID") {
        Ok(pid_text) => pid_text,
        Err(_) => return Ok(()),
    };
    let expected_live = std::env::var("PROBE_CONTRACT_EXPECT_LIVE")? == "1";
    let pid: u32 = pid_text.parse()?;
    match SystemProcessProbe.alive(pid) {
        Ok(alive) => {
            assert_eq!(alive, expected_live, "pid {pid}");
            Ok(())
        }
        Err(error) => Err(format!("probe pid {pid} failed: {error}").into()),
    }
}

#[test]
fn alive_ignores_path_kill_binary() -> TestResult {
    let root = stage_test_support::short_temp_root()?;
    let fake_bin = root.join("fake-bin");
    fs::create_dir(&fake_bin)?;
    write_script(&fake_bin, "kill", "#!/bin/sh\n: > \"$0.invoked\"\nexit 1\n")?;
    let marker = fake_bin.join("kill.invoked");

    let mut live = spawn_sleep("30")?;
    let pid = live.id();
    probe_in_child(pid, true, &fake_bin)?;
    assert!(
        !marker.exists(),
        "PATH kill binary was executed for a live pid"
    );
    live.kill()?;
    live.wait()?;
    probe_in_child(pid, false, &fake_bin)?;
    assert!(
        !marker.exists(),
        "PATH kill binary was executed for a dead pid"
    );

    let mut live = spawn_sleep("30")?;
    let pid = live.id();
    probe_in_child(pid, true, Path::new(""))?;
    live.kill()?;
    live.wait()?;
    probe_in_child(pid, false, Path::new(""))?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn alive_zombie_is_not_live() -> TestResult {
    let probe = SystemProcessProbe;
    let mut child = spawn_sleep("0")?;
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut zombie = false;
    while Instant::now() < deadline {
        let is_zombie = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| stage_engine::platform::parse_proc_stat_entry(pid, &stat))
            .is_some_and(|entry| entry.state == 'Z');
        if is_zombie {
            zombie = true;
            break;
        }
        std::thread::park_timeout(Duration::from_millis(1));
    }
    assert!(zombie, "child {pid} did not become a visible zombie");
    let result = probe.alive(pid);
    assert_eq!(result, Ok(false), "zombie child {pid} must not be live");
    child.wait()?;
    assert_eq!(probe.alive(pid), Ok(false), "reaped child {pid}");
    Ok(())
}

#[test]
fn stop_live_probe_error_is_unverified_not_stopped_or_clean() -> TestResult {
    let root = stage_test_support::short_temp_root()?;
    let mut child = spawn_sleep("30")?;
    let pid = child.id();
    let identity = SystemProcessProbe.start_identity(pid);
    let records = vec![record(pid, pid, identity)];
    let ledger = ProcessLedger::new(root.join("processes.jsonl"));

    let snapshot = ledger.classify_records(&records, &ErrorProbe)?;
    assert!(snapshot.live.is_empty());
    assert_eq!(snapshot.unverified.len(), 1);
    assert_eq!(snapshot.unverified[0].pid, pid);

    let report = ledger.stop_live_records(&records, Some(ProcessKind::Job), &ErrorProbe, 50)?;
    assert_eq!(report.unverified, vec![pid], "{report:?}");
    assert!(report.stopped.is_empty(), "{report:?}");
    assert!(report.remaining.is_empty(), "{report:?}");
    let (code, _) = report.failure("job");
    assert_eq!(code, ErrorCode::CleanupVerificationFailed);
    assert_eq!(
        SystemProcessProbe.alive(pid),
        Ok(true),
        "probe error must never signal a process"
    );
    child.kill()?;
    child.wait()?;
    Ok(())
}

#[test]
fn stop_live_timeout_with_probe_error_never_marks_stopped() -> TestResult {
    let root = stage_test_support::short_temp_root()?;
    let mut command = Command::new("/bin/sleep");
    command.arg("30");
    command.process_group(0);
    let mut child = command.spawn()?;
    let pid = child.id();
    let identity = SystemProcessProbe.start_identity(pid);
    let records = vec![record(pid, pid, identity)];
    let ledger = ProcessLedger::new(root.join("processes.jsonl"));
    let probe = LiveThenErrorProbe {
        calls: AtomicUsize::new(0),
    };
    let report = ledger.stop_live_records(&records, Some(ProcessKind::Job), &probe, 20)?;
    assert!(report.stopped.is_empty(), "{report:?}");
    assert!(
        report.remaining.contains(&pid) || report.unverified.contains(&pid),
        "unknown liveness must remain non-clean: {report:?}"
    );
    let (code, _) = report.failure("job");
    assert!(
        matches!(
            code,
            ErrorCode::CleanupJobStopFailed | ErrorCode::CleanupVerificationFailed
        ),
        "unexpected failure code {code:?}"
    );
    drop(child.kill());
    drop(child.wait());
    Ok(())
}
