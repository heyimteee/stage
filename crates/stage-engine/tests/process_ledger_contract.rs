#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap process ledger fixtures and temp roots"
    )
)]

use stage_engine::platform::{ProcessProbe, SystemProcessProbe};
use stage_engine::supervisor::{ProcessKind, ProcessLedger, ProcessLedgerRecord};
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
}

fn spawn_group_sleeper() -> std::process::Child {
    let mut command = Command::new("sleep");
    command.arg("30");
    command.process_group(0);
    command.spawn().unwrap()
}

fn alive(pid: u32) -> bool {
    SystemProcessProbe.alive(pid).unwrap()
}

fn record(pid: u32, pgid: u32, identity: Option<String>, kind: ProcessKind) -> ProcessLedgerRecord {
    ProcessLedgerRecord {
        schema_version: 1,
        ts_unix: 100,
        event: String::from("started"),
        kind,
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

#[test]
fn ledger_stop_live_kills_verified_process_groups_and_ignores_pid_reuse() {
    let root = temp_root("stop");
    let ledger = ProcessLedger::new(root.join("processes.jsonl"));
    let mut child = spawn_group_sleeper();
    let pid = child.id();
    let identity = SystemProcessProbe.start_identity(pid);
    ledger
        .append(&ProcessLedgerRecord {
            ts_unix: 101,
            start_identity: identity.clone(),
            ..record(pid, pid, identity.clone(), ProcessKind::Job)
        })
        .unwrap();
    let live = ledger.live_processes(&SystemProcessProbe).unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].pid, pid);

    let reused = {
        let mut stale = record(
            999_999,
            999_999,
            Some(String::from("different-identity")),
            ProcessKind::Job,
        );
        stale.event = String::from("started");
        stale
    };
    ledger.append(&reused).unwrap();
    let report = ledger
        .stop_live(Some(ProcessKind::Job), &SystemProcessProbe, 200)
        .unwrap();
    assert!(report.stopped.contains(&pid), "{report:?}");
    assert!(!report.remaining.contains(&pid));
    assert!(!alive(pid), "ledger-managed process {pid} survived");
    let still_live = ledger.live_processes(&SystemProcessProbe).unwrap();
    assert!(still_live
        .iter()
        .all(|entry| entry.pid != pid && entry.pid != 999_999));

    let mut watchdog_child = spawn_group_sleeper();
    let watchdog = watchdog_child.id();
    ledger
        .append(&record(
            watchdog,
            watchdog,
            SystemProcessProbe.start_identity(watchdog),
            ProcessKind::Watchdog,
        ))
        .unwrap();
    let job_report = ledger
        .stop_live(Some(ProcessKind::Job), &SystemProcessProbe, 200)
        .unwrap();
    assert!(!job_report.stopped.contains(&watchdog));
    assert!(alive(watchdog));
    let watchdog_report = ledger
        .stop_live(Some(ProcessKind::Watchdog), &SystemProcessProbe, 200)
        .unwrap();
    assert!(watchdog_report.stopped.contains(&watchdog));
    assert!(!alive(watchdog));
    let entries = ledger.read_all().unwrap();
    assert!(entries
        .iter()
        .any(|entry| entry.event == "killed" && entry.pid == pid));
    drop(child.wait());
    drop(watchdog_child.wait());
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn ledger_records_are_durable_jsonl_and_tolerate_torn_trailing_line() {
    let root = temp_root("durable");
    let path = root.join("processes.jsonl");
    let ledger = ProcessLedger::new(&path);
    ledger
        .append(&record(
            1234,
            1234,
            Some(String::from("t0")),
            ProcessKind::Job,
        ))
        .unwrap();
    let mut text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 1);
    text.push_str("{\"schema_version\":1,\"event\":\"started\"");
    fs::write(&path, text).unwrap();
    let entries = ledger.read_all().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].pid, 1234);
    assert!(Path::new(&path).is_file());
    ledger
        .append(&record(
            5678,
            5678,
            Some(String::from("t1")),
            ProcessKind::Job,
        ))
        .unwrap();
    let entries = ledger.read_all().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].pid, 5678);
    assert!(!fs::read_to_string(&path)
        .unwrap()
        .contains("\"event\":\"started\"}"));
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn unidentifiable_ledger_records_are_never_reported_or_killed() {
    let root = temp_root("identity");
    let ledger = ProcessLedger::new(root.join("processes.jsonl"));
    let mut child = spawn_group_sleeper();
    let pid = child.id();
    ledger
        .append(&record(pid, pid, None, ProcessKind::Job))
        .unwrap();
    let live = ledger.live_processes(&SystemProcessProbe).unwrap();
    assert!(live.iter().all(|entry| entry.pid != pid), "{live:?}");
    let report = ledger
        .stop_live(Some(ProcessKind::Job), &SystemProcessProbe, 100)
        .unwrap();
    assert!(!report.stopped.contains(&pid), "{report:?}");
    assert!(!report.remaining.contains(&pid), "{report:?}");
    assert!(alive(pid), "unidentifiable process must not be killed");
    let _ignored = Command::new("kill")
        .arg("-KILL")
        .arg(format!("-{pid}"))
        .status();
    drop(child.wait());
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn stop_live_waits_for_whole_group_to_die_after_term_and_kill() {
    let root = temp_root("drain-group");
    let script = root.join("graceful-leader.sh");
    fs::write(
        &script,
        "#!/bin/sh\ntrap 'exit 0' TERM\nsh -c 'trap \"\" TERM; sleep 30' &\necho $!\nwait\n",
    )
    .unwrap();
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let mut leader = {
        let mut spawned = None;
        for attempt in 0..40 {
            let mut command = Command::new(&script);
            command.process_group(0);
            command.stdout(std::process::Stdio::piped());
            match command.spawn() {
                Ok(child) => {
                    spawned = Some(child);
                    break;
                }
                Err(error)
                    if attempt < 39
                        && (error.kind() == std::io::ErrorKind::ExecutableFileBusy
                            || error.raw_os_error() == Some(26)) =>
                {
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "bounded spawn retry backoff on transient ETXTBSY after writing a test script"
                    )]
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("spawn leader: {error}"),
            }
        }
        spawned.unwrap()
    };
    let pid = leader.id();
    let identity = SystemProcessProbe.start_identity(pid);
    let stdout = leader.stdout.take().unwrap();
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let child_pid: u32 = line.trim().parse().unwrap();
    let ledger = ProcessLedger::new(root.join("processes.jsonl"));
    ledger
        .append(&record(pid, pid, identity, ProcessKind::Job))
        .unwrap();
    let report = ledger
        .stop_live(Some(ProcessKind::Job), &SystemProcessProbe, 150)
        .unwrap();
    assert!(report.stopped.contains(&pid), "{report:?}");
    assert!(
        !alive(child_pid),
        "group member {child_pid} survived TERM/KILL drain"
    );
    drop(leader.wait());
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn ledger_read_rejects_oversized_line() {
    let root = temp_root("oversized");
    let path = root.join("processes.jsonl");
    let text = "x".repeat(8 * 1024 * 1024);
    fs::write(&path, format!("{text}\n")).unwrap();
    let error = ProcessLedger::new(&path).read_all().unwrap_err();
    assert_eq!(error.code, stage_core::error::ErrorCode::HostIoError);
    assert!(error.message.contains("exceeds"), "{}", error.message);
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn stop_live_owned_records_uses_provided_snapshot_without_reread() {
    let root = temp_root("snapshot");
    let path = root.join("processes.jsonl");
    let ledger = ProcessLedger::new(&path);
    let mut child = spawn_group_sleeper();
    let pid = child.id();
    let identity = SystemProcessProbe.start_identity(pid);
    ledger
        .append(&record(pid, pid, identity, ProcessKind::Job))
        .unwrap();
    let records = ledger.read_all().unwrap();
    fs::remove_file(&path).unwrap();
    let report = ledger
        .stop_live_owned_records(
            &records,
            Some(ProcessKind::Job),
            "op-1",
            "demo",
            &SystemProcessProbe,
            200,
        )
        .unwrap();
    assert!(report.stopped.contains(&pid), "{report:?}");
    assert!(!alive(pid));
    drop(child.wait());
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn start_identity_has_one_definition_the_platform_process_identity() {
    let mut child = spawn_group_sleeper();
    let pid = child.id();
    let expected = stage_platform::process::ProcessIdentity::of(pid)
        .map(|identity| identity.as_str().to_owned());
    assert!(expected.is_some());
    assert_eq!(SystemProcessProbe.start_identity(pid), expected);
    drop(child.kill());
    drop(child.wait());
}

/// Records written by the engine before `ProcessIdentity` carry `ps -o lstart=` text. They cannot
/// be compared exactly, so they count as unknown: never adopted, never signalled.
#[test]
fn a_ledger_record_in_the_old_lstart_format_is_never_adopted_or_signalled() {
    let root = temp_root("legacy");
    let ledger = ProcessLedger::new(root.join("processes.jsonl"));
    let mut child = spawn_group_sleeper();
    let pid = child.id();
    ledger
        .append(&record(
            pid,
            pid,
            Some(String::from("Thu Dec 26 10:00:00 2026")),
            ProcessKind::Job,
        ))
        .unwrap();
    assert!(ledger
        .live_processes(&SystemProcessProbe)
        .unwrap()
        .is_empty());
    let report = ledger
        .stop_live(Some(ProcessKind::Job), &SystemProcessProbe, 150)
        .unwrap();
    assert!(report.stopped.is_empty(), "{report:?}");
    assert!(alive(pid), "an unverifiable record must not be signalled");
    drop(child.kill());
    drop(child.wait());
}

/// A live pid with a current-format identity that no longer matches is a different process (pid
/// reuse): it is not ours and not a verification failure.
#[test]
fn a_reused_pid_with_a_current_format_identity_is_dropped_not_unverified() {
    let root = temp_root("reused");
    let ledger = ProcessLedger::new(root.join("processes.jsonl"));
    let mut child = spawn_group_sleeper();
    let pid = child.id();
    ledger
        .append(&record(
            pid,
            pid,
            Some(String::from("linux:other-boot:1")),
            ProcessKind::Job,
        ))
        .unwrap();
    let report = ledger
        .stop_live(Some(ProcessKind::Job), &SystemProcessProbe, 150)
        .unwrap();
    assert!(report.unverified.is_empty(), "{report:?}");
    assert!(report.stopped.is_empty() && report.remaining.is_empty());
    assert!(alive(pid));
    drop(child.kill());
    drop(child.wait());
}

#[test]
fn stop_report_names_unverified_pids_in_a_verification_failure() {
    let report = stage_engine::supervisor::StopReport {
        unverified: vec![7, 9],
        ..Default::default()
    };
    let (code, message) = report.failure("job");
    assert_eq!(
        code,
        stage_core::error::ErrorCode::CleanupVerificationFailed
    );
    assert!(message.contains('7') && message.contains('9'), "{message}");
}
