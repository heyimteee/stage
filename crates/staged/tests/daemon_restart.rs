#![cfg_attr(
    all(test, feature = "fake-backend"),
    expect(
        clippy::unwrap_used,
        clippy::panic,
        reason = "integration test helpers unwrap daemon restart fixtures, pipes and sockets"
    )
)]
#![cfg(feature = "fake-backend")]

use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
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

fn connect(socket: &Path) -> (UnixStream, BufReader<UnixStream>) {
    let stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let reader = BufReader::new(stream.try_clone().unwrap());
    (stream, reader)
}

fn call(socket: &Path, request: Value) -> Value {
    let (mut stream, mut reader) = connect(socket);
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
    let release = root.join("release.pipe");
    let mkfifo = Command::new("mkfifo")
        .arg(&started)
        .arg(&release)
        .status()
        .unwrap();
    assert!(mkfifo.success(), "mkfifo failed");
    let pid_file = root.join("pid.txt");
    let script = project.join("tests/slow.sh");
    fs::write(
        &script,
        "#!/bin/sh\nset -eu\necho $$ > \"$PID_FILE\"\necho start >> \"$COUNTER_FILE\"\necho started > \"$MARKER_FILE\"\nIFS= read -r _line < \"$RELEASE_FILE\"\necho done >> \"$COUNTER_FILE\"\n",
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
    RELEASE_FILE: {}
tests:
  - name: slow
    run: ./tests/slow.sh
    timeout: 20s
"#,
        counter.to_string_lossy(),
        started.to_string_lossy(),
        pid_file.to_string_lossy(),
        release.to_string_lossy()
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
    let mut orphan = OrphanScriptGuard::new(pid_file.clone());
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
    orphan.release(&release, &counter);
    let released = fs::read_to_string(&counter).unwrap_or_default();
    assert!(
        released.contains("done"),
        "released orphaned script must complete: {released:?}"
    );
    let _ignored = child2.kill();
    let _ignored = child2.wait();
    let _ignored = fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700));
}

struct OrphanScriptGuard {
    pid_file: std::path::PathBuf,
    released: bool,
}

impl OrphanScriptGuard {
    fn new(pid_file: std::path::PathBuf) -> Self {
        Self {
            pid_file,
            released: false,
        }
    }

    fn release(&mut self, release_pipe: &Path, counter: &Path) {
        let mut pipe = fs::OpenOptions::new()
            .write(true)
            .open(release_pipe)
            .unwrap();
        pipe.write_all(b"release\n").unwrap();
        drop(pipe);
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !fs::read_to_string(counter)
            .map(|text| text.contains("done"))
            .unwrap_or(false)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "released orphaned script did not finish"
            );
            std::thread::yield_now();
        }
        self.released = true;
    }
}

impl Drop for OrphanScriptGuard {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let Ok(text) = fs::read_to_string(&self.pid_file) else {
            return;
        };
        let Ok(pid) = text.trim().parse::<u32>() else {
            return;
        };
        let _ignored = Command::new("kill").arg(pid.to_string()).status();
    }
}
