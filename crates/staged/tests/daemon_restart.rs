#![cfg(feature = "fake-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::result_large_err)]

use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

fn temp_root(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "stage-restart-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    root
}

fn spawn_staged(root: &Path, socket: &Path) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_staged"))
        .args(["--backend", "fake", "--socket"])
        .arg(socket)
        .env("STAGE_HOME", root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let read = reader.read_line(&mut line).unwrap();
    if read == 0 || !line.contains("staged ready socket=") {
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            drop(pipe.read_to_string(&mut stderr));
        }
        panic!("daemon did not report readiness: stdout={line:?} stderr={stderr}");
    }
    child
}

fn send(stream: &mut UnixStream, value: &Value) {
    let text = serde_json::to_string(value).unwrap();
    stream.write_all(text.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    stream.flush().unwrap();
}

fn read_line(reader: &mut BufReader<UnixStream>) -> Value {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).unwrap()
}

fn call(socket: &Path, request: Value) -> Value {
    let mut stream = UnixStream::connect(socket).unwrap();
    let reader_stream = stream.try_clone().unwrap();
    let mut reader = BufReader::new(reader_stream);
    send(
        &mut stream,
        &json!({"op": "hello", "protocol": 2, "client": {"name": "restart-test"}}),
    );
    assert_eq!(read_line(&mut reader)["ok"], true);
    send(&mut stream, &request);
    read_line(&mut reader)
}

#[test]
fn kill_9_restart_reconciles_persisted_run_without_duplicate_side_effects() {
    let root = temp_root("kill9");
    let socket = root.join("runtime/control.sock");
    let project = root.join("project");
    fs::create_dir_all(project.join("tests")).unwrap();
    fs::create_dir_all(project.join("fixtures/profile")).unwrap();
    fs::write(project.join("fixtures/profile/prefs.txt"), "seed\n").unwrap();
    let counter = root.join("counter.txt");
    let started = root.join("started.pipe");
    let mkfifo = Command::new("mkfifo").arg(&started).status().unwrap();
    assert!(mkfifo.success(), "mkfifo failed");
    let pid_file = root.join("pid.txt");
    let script = project.join("tests/slow.sh");
    fs::write(
        &script,
        "#!/bin/sh\nset -eu\necho $$ > \"$PID_FILE\"\necho start >> \"$COUNTER_FILE\"\necho started > \"$MARKER_FILE\"\nsleep 5\necho done >> \"$COUNTER_FILE\"\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let yaml = format!(
        r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin, bare]
  default: twin
environment:
  locale: en_US.UTF-8
  timezone: UTC
  keyboard_layout: US
  fixture_home: ./fixtures/profile
  env:
    COUNTER_FILE: {}
    MARKER_FILE: {}
    PID_FILE: {}
tests:
  - name: slow
    run: ./tests/slow.sh
    timeout: 20s
"#,
        counter.to_string_lossy(),
        started.to_string_lossy(),
        pid_file.to_string_lossy()
    );
    let stagefile = project.join("Stagefile.yaml");
    fs::write(&stagefile, yaml).unwrap();

    let mut child = spawn_staged(&root, &socket);
    let detached = call(
        &socket,
        json!({
            "op": "tests.run",
            "id": "start",
            "owner": "agent-a",
            "idempotency_key": "restart-key",
            "params": {
                "file": stagefile.to_string_lossy(),
                "mode": "twin",
                "test": "slow",
                "wait": false,
            },
        }),
    );
    assert_eq!(detached["ok"], true, "{detached}");
    let run_id = detached["result"]["run_id"].as_str().unwrap().to_owned();
    let approval = call(
        &socket,
        json!({
            "op": "approvals.request",
            "id": "approval-before-kill",
            "owner": "agent-a",
            "params": {"kind": "helper_action", "summary": "must survive kill -9"},
        }),
    );
    assert_eq!(approval["ok"], true, "{approval}");
    let approval_id = approval["result"]["id"].as_str().unwrap().to_owned();
    let mut pipe = fs::File::open(&started).unwrap();
    let mut started_line = String::new();
    pipe.read_to_string(&mut started_line).unwrap();
    assert_eq!(started_line.trim(), "started");
    child.kill().unwrap();
    let _ignored = child.wait();

    let mut child2 = spawn_staged(&root, &socket);
    let events = call(
        &socket,
        json!({"op": "events.list", "id": "events", "params": {}}),
    );
    assert_eq!(events["ok"], true, "{events}");
    let event_types: Vec<&str> = events["result"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["type"].as_str())
        .collect();
    assert!(event_types.contains(&"daemon.restarted"), "{event_types:?}");
    assert!(
        event_types.contains(&"run.reconciled") || event_types.contains(&"run.finalized"),
        "{event_types:?}"
    );

    let approvals = call(
        &socket,
        json!({"op": "approvals.list", "id": "approvals", "params": {}}),
    );
    assert_eq!(approvals["ok"], true, "{approvals}");
    assert!(
        approvals["result"]["approvals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == approval_id.as_str()),
        "approval WAL/snapshot must survive kill -9: {approvals}"
    );

    let shown = call(
        &socket,
        json!({"op": "runs.show", "id": "show", "params": {"run_id": run_id}}),
    );
    assert_eq!(shown["ok"], true, "{shown}");
    assert_eq!(shown["result"]["owner"], "agent-a", "{shown}");
    assert_ne!(shown["result"]["result"].as_str(), Some("pass"), "{shown}");
    let cancel_wrong_owner = call(
        &socket,
        json!({
            "op": "runs.cancel",
            "id": "cancel-wrong-owner",
            "owner": "agent-b",
            "params": {"run_id": run_id},
        }),
    );
    assert_eq!(cancel_wrong_owner["ok"], false, "{cancel_wrong_owner}");
    assert_eq!(
        cancel_wrong_owner["errors"][0]["code"], "policy.lease_owner_mismatch",
        "{cancel_wrong_owner}"
    );
    let cancel_owner = call(
        &socket,
        json!({
            "op": "runs.cancel",
            "id": "cancel-owner",
            "owner": "agent-a",
            "params": {"run_id": run_id},
        }),
    );
    assert_eq!(cancel_owner["ok"], false, "{cancel_owner}");
    assert_eq!(
        cancel_owner["errors"][0]["code"], "daemon.state_stale",
        "{cancel_owner}"
    );
    assert!(
        matches!(
            shown["result"]["state"].as_str(),
            Some("failed" | "cancelled" | "incomplete" | "error" | "cleanup_failed")
        ),
        "{shown}"
    );

    let replay = call(
        &socket,
        json!({
            "op": "tests.run",
            "id": "replay",
            "owner": "agent-a",
            "idempotency_key": "restart-key",
            "params": {
                "file": stagefile.to_string_lossy(),
                "mode": "twin",
                "test": "slow",
                "wait": true,
            },
        }),
    );
    assert_eq!(replay["ok"], false, "{replay}");
    assert_eq!(
        replay["errors"][0]["details"]["status"], "failed",
        "{replay}"
    );
    assert_eq!(
        replay["errors"][0]["details"]["recoverable"], false,
        "{replay}"
    );
    let text = fs::read_to_string(&counter).unwrap_or_default();
    assert_eq!(
        text.lines().filter(|line| *line == "start").count(),
        1,
        "restart replay re-executed the test: {text:?}"
    );
    assert!(
        !text.contains("done"),
        "orphaned script completed after restart: {text:?}"
    );
    let _ignored = child2.kill();
    let _ignored = child2.wait();
    let _ignored = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn daemon_restart_reattach_or_taints_viewer_and_requires_reset() {
    let root = temp_root("viewer-restart");
    let socket = root.join("runtime/control.sock");
    let mut child = spawn_staged(&root, &socket);
    let up = call(
        &socket,
        json!({
            "op": "stages.up",
            "id": "up-1",
            "owner": "agent-a",
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up["ok"], true, "{up}");
    assert_eq!(up["result"]["state"], "ready");
    child.kill().unwrap();
    let _ignored = child.wait();

    let mut child2 = spawn_staged(&root, &socket);
    let shown = call(
        &socket,
        json!({"op": "stages.show", "id": "show", "params": {"stage": "demo"}}),
    );
    assert_eq!(shown["ok"], true, "{shown}");
    // The deterministic fake viewer is not re-attached across processes, so recovery must taint.
    assert_eq!(shown["result"]["state"], "failed", "{shown}");
    let taint = shown["result"]["session"]["taint"]
        .as_array()
        .expect("taint array");
    assert!(
        taint.iter().any(|item| item == "viewer.dropped"),
        "expected viewer.dropped taint: {shown}"
    );
    let events = call(
        &socket,
        json!({"op": "events.list", "id": "events", "params": {}}),
    );
    let types: Vec<&str> = events["result"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["type"].as_str())
        .collect();
    assert!(
        types.contains(&"session.tainted") || types.contains(&"daemon.restarted"),
        "{types:?}"
    );
    let health = call(
        &socket,
        json!({"op": "daemon.health", "id": "health", "params": {}}),
    );
    assert_eq!(health["ok"], true, "{health}");
    assert_eq!(health["result"]["session"]["present"], false);
    assert_eq!(health["result"]["viewer"]["connected"], false);
    assert_eq!(
        health["result"]["session"]["tainted"][0], "viewer.dropped",
        "{health}"
    );

    // Tainted sessions require down/reset before the next up; down clears taint after verification.
    let up_blocked = call(
        &socket,
        json!({
            "op": "stages.up",
            "id": "up-blocked",
            "owner": "agent-a",
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up_blocked["ok"], false, "{up_blocked}");
    assert_eq!(
        up_blocked["errors"][0]["code"], "session.tainted",
        "{up_blocked}"
    );
    let down = call(
        &socket,
        json!({
            "op": "stages.down",
            "id": "down-1",
            "owner": "agent-a",
            "params": {"stage": "demo"},
        }),
    );
    assert_eq!(down["ok"], true, "{down}");
    assert_eq!(down["result"]["state"], "down", "{down}");
    assert_eq!(down["result"]["cleanup"]["status"], "clean", "{down}");
    let up2 = call(
        &socket,
        json!({
            "op": "stages.up",
            "id": "up-2",
            "owner": "agent-a",
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up2["ok"], true, "{up2}");
    assert_eq!(up2["result"]["state"], "ready");
    let _ignored = child2.kill();
    let _ignored = child2.wait();
    let _ignored = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
    stage_testkit::cleanup_temp_root(&root);
}
