#![cfg(feature = "fake-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::result_large_err)]

use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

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

#[expect(
    clippy::disallowed_methods,
    reason = "poll for the child daemon's observable listening socket before driving it"
)]
fn wait_for_socket(path: &Path) {
    for _ in 0..200 {
        if UnixStream::connect(path).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("daemon socket {} did not become ready", path.display());
}

#[expect(
    clippy::disallowed_methods,
    reason = "poll for the test script's observable start marker before killing the daemon"
)]
fn wait_for_file(path: &Path) {
    for _ in 0..300 {
        if path.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("marker {} was not written", path.display());
}

fn spawn_staged(root: &Path, socket: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_staged"))
        .args(["--backend", "fake", "--socket"])
        .arg(socket)
        .env("STAGE_HOME", root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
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
    let started = root.join("started.txt");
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
    wait_for_socket(&socket);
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
    wait_for_file(&started);
    child.kill().unwrap();
    let _ignored = child.wait();

    let mut child2 = spawn_staged(&root, &socket);
    wait_for_socket(&socket);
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

    let shown = call(
        &socket,
        json!({"op": "runs.show", "id": "show", "params": {"run_id": run_id}}),
    );
    assert_eq!(shown["ok"], true, "{shown}");
    assert_ne!(shown["result"]["result"].as_str(), Some("pass"), "{shown}");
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
    let _ignored = fs::remove_dir_all(&root);
}
