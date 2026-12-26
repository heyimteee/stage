#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap supervisor fixtures and temp roots"
    )
)]

use stage_engine::supervisor::{LocalSupervisor, ProcessSpec, ProcessSupervisor};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
}

fn write_script(root: &Path, name: &str, body: &str) -> PathBuf {
    let path = root.join(name);
    fs::write(&path, body).unwrap();
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&path, permissions).unwrap();
    path
}

fn alive(pid: u32) -> bool {
    use stage_engine::platform::ProcessProbe;
    stage_engine::platform::SystemProcessProbe.alive(pid)
}

#[test]
fn local_supervisor_runs_argv_exactly_captures_exit_and_bounds_timeout() {
    let root = temp_root("exit-timeout");
    let _ignored = fs::remove_file(root.join("child.pid"));
    let script = write_script(
        &root,
        "long.sh",
        "#!/bin/sh\nsleep 30 &\necho $! > \"$1\"\nwait\n",
    );
    let pid_file = root.join("child.pid");
    let _ignored = fs::remove_file(&pid_file);
    let supervisor = LocalSupervisor::new();
    let spec = ProcessSpec {
        argv: vec![
            script.to_string_lossy().into_owned(),
            pid_file.to_string_lossy().into_owned(),
        ],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 250,
        kill_grace_ms: 100,
        stdout_path: root.join("out.stdout"),
        stderr_path: root.join("out.stderr"),
        ledger: None,
    };
    let started = Instant::now();
    let result = supervisor.run(&spec, &|| false).unwrap();
    let elapsed = started.elapsed();
    assert!(result.timed_out);
    assert!(!result.cancelled);
    assert!(result.duration_ms >= 200);
    assert!(elapsed < Duration::from_secs(5), "timeout took {elapsed:?}");
    assert!(result.exit_code.is_none() || result.signal.is_some());
    assert!(root.join("out.stdout").is_file());
    assert!(root.join("out.stderr").is_file());
    if let Ok(text) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = text.trim().parse::<u32>() {
            let _ignored = Command::new("kill")
                .arg("-KILL")
                .arg(format!("-{pid}"))
                .status();
            assert!(!alive(pid), "child process {pid} survived timeout kill");
        }
    }

    let exit_script = write_script(
        &root,
        "exit7.sh",
        "#!/bin/sh\necho out\necho err >&2\nexit 7\n",
    );
    let spec = ProcessSpec {
        argv: vec![exit_script.to_string_lossy().into_owned()],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 5000,
        kill_grace_ms: 100,
        stdout_path: root.join("exit.stdout"),
        stderr_path: root.join("exit.stderr"),
        ledger: None,
    };
    let result = supervisor.run(&spec, &|| false).unwrap();
    assert_eq!(result.exit_code, Some(7));
    assert!(!result.timed_out);
    assert_eq!(
        fs::read_to_string(root.join("exit.stdout")).unwrap(),
        "out\n"
    );
    assert_eq!(
        fs::read_to_string(root.join("exit.stderr")).unwrap(),
        "err\n"
    );
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn local_supervisor_cancel_kills_process_group_and_sets_cancelled() {
    let root = temp_root("cancel");
    let ready = root.join("cancel.ready");
    let mut script_body = String::from("#!/bin/sh\nprintf 'ready\\n' > \"");
    script_body.push_str(&ready.to_string_lossy());
    script_body.push_str("\"\nexec sleep 30\n");
    let script = write_script(&root, "sleep.sh", &script_body);
    let supervisor = LocalSupervisor::new();
    let spec = ProcessSpec {
        argv: vec![
            script.to_string_lossy().into_owned(),
            ready.to_string_lossy().into_owned(),
        ],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 10_000,
        kill_grace_ms: 100,
        stdout_path: root.join("cancel.stdout"),
        stderr_path: root.join("cancel.stderr"),
        ledger: None,
    };
    let started = Instant::now();
    let cancel_ready = ready.clone();
    let result = supervisor.run(&spec, &|| cancel_ready.exists()).unwrap();
    assert!(result.cancelled);
    assert!(!result.timed_out);
    assert!(started.elapsed() < Duration::from_secs(5));
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn local_supervisor_drains_background_survivors_on_normal_exit() {
    let root = temp_root("drain-normal");
    let pid_file = root.join("survivor.pid");
    let script = write_script(
        &root,
        "background.sh",
        "#!/bin/sh\nsleep 30 &\necho $! > \"$1\"\nexit 0\n",
    );
    let supervisor = LocalSupervisor::new();
    let spec = ProcessSpec {
        argv: vec![
            script.to_string_lossy().into_owned(),
            pid_file.to_string_lossy().into_owned(),
        ],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 5000,
        kill_grace_ms: 100,
        stdout_path: root.join("drain.stdout"),
        stderr_path: root.join("drain.stderr"),
        ledger: None,
    };
    let result = supervisor.run(&spec, &|| false).unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert!(result.residual_group_killed);
    let pid: u32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        !alive(pid),
        "background survivor {pid} survived normal exit drain"
    );
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn local_supervisor_bounds_head_and_tail_log_capture_with_truncation_marker() {
    let root = temp_root("bounded-output");
    let script = write_script(
        &root,
        "loud.sh",
        "#!/bin/sh\nhead -c 6000000 /dev/zero | tr '\\0' 'x'\nhead -c 6000000 /dev/zero | tr '\\0' 'y' >&2\nexit 0\n",
    );
    let supervisor = LocalSupervisor::new();
    let stdout_path = root.join("loud.stdout");
    let stderr_path = root.join("loud.stderr");
    let spec = ProcessSpec {
        argv: vec![script.to_string_lossy().into_owned()],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 10_000,
        kill_grace_ms: 100,
        stdout_path: stdout_path.clone(),
        stderr_path: stderr_path.clone(),
        ledger: None,
    };
    let result = supervisor.run(&spec, &|| false).unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert!(result.stdout_truncated);
    assert!(result.stderr_truncated);
    assert_eq!(result.stdout_total_bytes, 6_000_000);
    assert_eq!(result.stderr_total_bytes, 6_000_000);
    let stdout = fs::read(&stdout_path).unwrap();
    let stderr = fs::read(&stderr_path).unwrap();
    let max_captured = 2 * 1024 * 1024 + 128;
    assert!(
        stdout.len() <= max_captured,
        "stdout captured {} bytes",
        stdout.len()
    );
    assert!(
        stderr.len() <= max_captured,
        "stderr captured {} bytes",
        stderr.len()
    );
    let stdout_text = String::from_utf8_lossy(&stdout);
    assert!(stdout_text.contains("[truncated "));
    assert!(stdout.starts_with(&vec![b'x'; 1024]));
    assert!(stdout.ends_with(&vec![b'x'; 1024]));
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn supervisor_records_prespawn_intent_then_confirms_started_identity() {
    use stage_engine::supervisor::{ProcessKind, ProcessLedger, ProcessLedgerConfig};
    let root = temp_root("intent");
    let ledger_path = root.join("processes.jsonl");
    let script = write_script(&root, "ok.sh", "#!/bin/sh\nexit 0\n");
    let spec = ProcessSpec {
        argv: vec![script.to_string_lossy().into_owned()],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 5000,
        kill_grace_ms: 100,
        stdout_path: root.join("intent.stdout"),
        stderr_path: root.join("intent.stderr"),
        ledger: Some(ProcessLedgerConfig {
            path: ledger_path.clone(),
            owner_op: String::from("op-1"),
            stage: String::from("demo"),
            run_id: String::from("run-1"),
            kind: ProcessKind::Job,
        }),
    };
    let result = LocalSupervisor::new().run(&spec, &|| false).unwrap();
    assert_eq!(result.exit_code, Some(0));
    let entries = ProcessLedger::new(&ledger_path).read_all().unwrap();
    let events: Vec<&str> = entries.iter().map(|entry| entry.event.as_str()).collect();
    assert_eq!(events, vec!["intent", "started", "finished"], "{entries:?}");
    assert_eq!(entries[0].pid, 0);
    assert!(entries[0].start_identity.is_none());
    assert!(entries[1].pid > 0);
    assert!(entries[1]
        .start_identity
        .as_deref()
        .is_some_and(|value| !value.is_empty()));
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn supervisor_refuses_to_run_ledgered_process_without_start_identity() {
    use stage_engine::platform::ProcessProbe;
    use stage_engine::supervisor::{ProcessKind, ProcessLedger, ProcessLedgerConfig};
    struct NoIdentity;
    impl ProcessProbe for NoIdentity {
        fn alive(&self, _pid: u32) -> bool {
            true
        }
    }
    let root = temp_root("no-identity");
    let ledger_path = root.join("processes.jsonl");
    let pid_file = root.join("child.pid");
    let mut script_body = String::from("#!/bin/sh\necho $$ > \"");
    script_body.push_str(&pid_file.to_string_lossy());
    script_body.push_str("\"\nsleep 30\n");
    let script = write_script(&root, "sleep.sh", &script_body);
    let spec = ProcessSpec {
        argv: vec![script.to_string_lossy().into_owned()],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 5000,
        kill_grace_ms: 100,
        stdout_path: root.join("no-id.stdout"),
        stderr_path: root.join("no-id.stderr"),
        ledger: Some(ProcessLedgerConfig {
            path: ledger_path.clone(),
            owner_op: String::from("op-1"),
            stage: String::from("demo"),
            run_id: String::from("run-1"),
            kind: ProcessKind::Job,
        }),
    };
    let supervisor = LocalSupervisor::with_probe(Arc::new(NoIdentity));
    let error = supervisor.run(&spec, &|| false).unwrap_err();
    assert_eq!(error.code, stage_core::error::ErrorCode::HostCommandFailed);
    if let Ok(text) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = text.trim().parse::<u32>() {
            assert!(!alive(pid), "unidentified process {pid} survived refusal");
        }
    }
    let entries = ProcessLedger::new(&ledger_path).read_all().unwrap();
    assert!(
        entries.iter().all(|entry| entry.event != "started"),
        "{entries:?}"
    );
    assert!(
        entries.iter().any(|entry| entry.event == "intent"),
        "{entries:?}"
    );
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn ledgered_process_never_runs_before_its_started_record_is_durable() {
    use stage_engine::supervisor::{ProcessKind, ProcessLedgerConfig};
    let root = temp_root("ledger-before-exec");
    let ledger_path = root.join("processes.jsonl");
    let script = write_script(
        &root,
        "snapshot.sh",
        "#!/bin/sh\ncat \"$1\" > \"$2\"\necho \"$$\" > \"$3\"\n",
    );
    let supervisor = LocalSupervisor::new();
    for round in 0..12 {
        let snapshot = root.join(format!("ledger-at-start-{round}"));
        let pid_file = root.join(format!("pid-{round}"));
        let spec = ProcessSpec {
            argv: vec![
                script.to_string_lossy().into_owned(),
                ledger_path.to_string_lossy().into_owned(),
                snapshot.to_string_lossy().into_owned(),
                pid_file.to_string_lossy().into_owned(),
            ],
            cwd: Some(root.to_path_buf()),
            env: BTreeMap::new(),
            timeout_ms: 5_000,
            kill_grace_ms: 100,
            stdout_path: root.join("out.stdout"),
            stderr_path: root.join("out.stderr"),
            ledger: Some(ProcessLedgerConfig {
                path: ledger_path.clone(),
                owner_op: String::from("op-1"),
                stage: String::from("demo"),
                run_id: format!("run-{round}"),
                kind: ProcessKind::Job,
            }),
        };
        let result = supervisor.run(&spec, &|| false).unwrap();
        assert_eq!(result.exit_code, Some(0), "round {round}: {result:?}");
        let pid = fs::read_to_string(&pid_file).unwrap().trim().to_owned();
        let seen = fs::read_to_string(&snapshot).unwrap();
        assert!(
            seen.lines().any(
                |line| line.contains("\"started\"") && line.contains(&format!("\"pid\":{pid}"))
            ),
            "round {round}: program ran before its started record was durable: {seen}"
        );
    }
}
