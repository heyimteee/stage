#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::result_large_err)]

use serde_json::{json, Value};
use stage_core::api::Limits;
use stage_core::mode::ModeId;
use stage_core::redact::Redactor;
use stage_engine::journal::Journal;
use stage_engine::locks::HostLease;
use stage_engine::platform::{Clock, SystemClock, SystemProcessProbe};
use stage_engine::roots::EngineRoots;
use staged::daemon::{Daemon, DaemonConfig, PlatformFactory};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

struct Harness {
    root: PathBuf,
    roots: EngineRoots,
    running: Option<staged::daemon::RunningDaemon>,
    socket: PathBuf,
    platforms: Vec<stage_testkit::FakePlatform>,
}

impl Harness {
    fn inner(&self) -> Arc<staged::daemon::DaemonInner> {
        self.running.as_ref().unwrap().inner()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(running) = self.running.take() {
            running.stop();
        }
        stage_testkit::cleanup_temp_root(&self.root);
    }
}

fn temp_root(name: &str) -> PathBuf {
    stage_testkit::short_socket_root(name)
}

fn test_daemon_config() -> DaemonConfig {
    DaemonConfig {
        redactor: Some(Redactor::for_single_user(
            "stage-test",
            "/tmp/stage-test-home",
        )),
        ..DaemonConfig::default()
    }
}

fn factory_for_modes(modes: &[ModeId]) -> (PlatformFactory, Vec<stage_testkit::FakePlatform>) {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut bundles = BTreeMap::new();
    let mut platforms = Vec::new();
    for mode in modes {
        let platform = stage_testkit::FakePlatform::matrix_with_clock(*mode, clock.clone());
        bundles.insert(*mode, platform.bundle());
        platforms.push(platform);
    }
    let bundles = Arc::new(bundles);
    let factory: PlatformFactory = Arc::new(move |mode| {
        bundles.get(&mode).cloned().ok_or_else(|| {
            stage_core::error::StageError::new(
                stage_core::error::ErrorCode::CapabilityModeUnavailable,
                stage_core::error::Phase::Preflight,
                format!("mode {mode} unavailable in test backend"),
            )
        })
    });
    (factory, platforms)
}

fn start_harness(name: &str) -> Harness {
    start_harness_with(name, &[ModeId::Shadow, ModeId::Twin, ModeId::Bare], |_| {})
}

fn start_harness_with(
    name: &str,
    modes: &[ModeId],
    configure: impl FnOnce(&mut DaemonConfig),
) -> Harness {
    let root = temp_root(name);
    let roots = EngineRoots::under(&root);
    stage_testkit::assert_short_socket_path(&roots.runtime_root.join("control.sock"));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut config = test_daemon_config();
    configure(&mut config);
    let (factory, platforms) = factory_for_modes(modes);
    let daemon = Daemon::new(roots.clone(), factory, clock, config).unwrap();
    let running = daemon.start(None).unwrap();
    let socket = running.socket_path().to_path_buf();
    Harness {
        root,
        roots,
        running: Some(running),
        socket,
        platforms,
    }
}

fn connect(socket: &Path) -> (UnixStream, BufReader<UnixStream>) {
    let stream = UnixStream::connect(socket).unwrap();
    let reader = BufReader::new(stream.try_clone().unwrap());
    (stream, reader)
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

fn hello(stream: &mut UnixStream, reader: &mut BufReader<UnixStream>, protocol: u64) -> Value {
    send(
        stream,
        &json!({
            "op": "hello",
            "protocol": protocol,
            "client": {"name": "test-client", "version": "1.0"},
        }),
    );
    read_line(reader)
}

fn call(socket: &Path, request: Value) -> Value {
    let (mut stream, mut reader) = connect(socket);
    let hello = hello(&mut stream, &mut reader, 2);
    assert_eq!(hello["ok"], true, "{hello}");
    let mut request = request;
    if let Some(object) = request.as_object_mut() {
        object.entry("id").or_insert_with(|| json!("req-1"));
    }
    send(&mut stream, &request);
    read_line(&mut reader)
}

fn write_fixture(project: &Path, scripts: &[(&str, &str)]) {
    fs::create_dir_all(project.join("tests")).unwrap();
    fs::create_dir_all(project.join("fixtures/profile")).unwrap();
    fs::write(project.join("fixtures/profile/prefs.txt"), "seed\n").unwrap();
    for (name, body) in scripts {
        let path = project.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn stagefile(counter: &Path, extra_test: bool) -> String {
    let extra = if extra_test {
        "\n  - name: slow\n    run: ./tests/sleep.sh\n    timeout: 10s\n"
    } else {
        ""
    };
    format!(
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
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
    requires: [gui, clipboard]
{extra}"#,
        counter.to_string_lossy()
    )
}

fn write_stagefile(project: &Path, counter: &Path, extra_test: bool) -> PathBuf {
    let path = project.join("Stagefile.yaml");
    fs::write(&path, stagefile(counter, extra_test)).unwrap();
    path
}

#[test]
fn socket_is_private_hello_negotiates_and_unsupported_protocol_fails_closed() {
    let h = start_harness("hello");
    let dir = h.socket.parent().unwrap();
    let dir_mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
    let socket_mode = fs::metadata(&h.socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(socket_mode, 0o600);

    let (mut stream, mut reader) = connect(&h.socket);
    let response = hello(&mut stream, &mut reader, 2);
    assert_eq!(response["ok"], true, "{response}");
    assert_eq!(response["protocol_version"], 2);
    assert_eq!(response["min_supported"], 2);
    assert_eq!(response["backend"]["kind"], "fake");
    assert_eq!(response["backend_kind"], "fake");
    assert!(response["backend"]["version"].is_string());
    assert!(response["daemon_instance_id"].as_str().is_some());
    assert_eq!(response["schemas"]["event"], 2);
    assert!(response["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item == "events.cursor"));
    assert!(response["ops"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item == "tests.run"));
    assert_eq!(
        response["limits"]["max_request_bytes"],
        Limits::default().max_request_bytes
    );
    assert!(response["modes"].is_object());

    let (mut stream, mut reader) = connect(&h.socket);
    let rejected = hello(&mut stream, &mut reader, 1);
    assert_eq!(rejected["ok"], false);
    assert_eq!(rejected["errors"][0]["code"], "daemon.protocol_unsupported");
    assert_eq!(rejected["errors"][0]["class"], "environment_failure");

    let (mut stream, mut reader) = connect(&h.socket);
    send(
        &mut stream,
        &json!({"op": "modes.list", "id": "r1", "params": {}}),
    );
    let without_hello = read_line(&mut reader);
    assert_eq!(without_hello["ok"], false);
    assert_eq!(
        without_hello["errors"][0]["code"],
        "daemon.protocol_unsupported"
    );
}

#[test]
fn managed_tests_run_replays_idempotency_conflicts_fail_closed_and_records_events() {
    let h = start_harness("managed");
    let project = h.root.join("project");
    write_fixture(
        &project,
        &[(
            "tests/smoke.sh",
            "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
        )],
    );
    let counter = h.root.join("counter.txt");
    let file = write_stagefile(&project, &counter, false);
    let params = || {
        json!({
            "file": file.to_string_lossy(),
            "mode": "twin",
            "wait": true,
        })
    };
    let missing_owner = call(
        &h.socket,
        json!({"op": "tests.run", "id": "no-owner", "params": params()}),
    );
    assert_eq!(missing_owner["ok"], false);
    assert_eq!(
        missing_owner["errors"][0]["code"],
        "policy.lease_owner_mismatch"
    );
    assert_eq!(missing_owner["errors"][0]["class"], "policy_refusal");
    assert!(!counter.exists());

    let mut request = json!({
        "op": "tests.run",
        "id": "run-1",
        "owner": "agent-a",
        "idempotency_key": "key-1",
        "params": params(),
    });
    let first = call(&h.socket, request.clone());
    assert_eq!(first["ok"], true, "{first}");
    assert_eq!(first["operation"], "tests.run");
    assert_eq!(first["backend"]["kind"], "fake");
    assert_eq!(first["backend_kind"], "fake");
    assert_eq!(first["result"]["work_result"], "pass");
    assert_eq!(first["result"]["result"], "pass");
    assert_eq!(
        first["result"]["capability_results"]["gui"]["status"],
        "available"
    );
    assert!(first["result"]["capability_results"]["gui"]
        .get("available")
        .is_none());
    assert_eq!(first["cleanup"]["verified"], true);
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);

    request["id"] = json!("run-2");
    let replay = call(&h.socket, request);
    assert_eq!(replay["ok"], true, "{replay}");
    assert_eq!(replay["replayed"], true);
    assert_eq!(replay["run_id"], first["run_id"]);
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);

    let conflict = call(
        &h.socket,
        json!({
            "op": "tests.run",
            "id": "run-conflict",
            "owner": "agent-a",
            "idempotency_key": "key-1",
            "params": {
                "file": file.to_string_lossy(),
                "mode": "shadow",
                "wait": true,
            },
        }),
    );
    assert_eq!(conflict["ok"], false);
    assert_eq!(conflict["errors"][0]["code"], "daemon.idempotency_conflict");
    assert_eq!(conflict["errors"][0]["class"], "user_error");
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);

    let events = call(
        &h.socket,
        json!({"op": "events.list", "id": "ev", "params": {"run_id": first["run_id"]}}),
    );
    assert_eq!(events["ok"], true, "{events}");
    let types: Vec<&str> = events["result"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["type"].as_str())
        .collect();
    assert!(types.contains(&"run.started"), "{types:?}");
    assert!(types.contains(&"run.finalized"), "{types:?}");
    for event in events["result"]["events"].as_array().unwrap() {
        assert_eq!(event["data"]["backend"]["kind"], "fake", "{event}");
        assert_eq!(event["data"]["backend_kind"], "fake", "{event}");
        assert_eq!(event["backend"]["kind"], "fake", "{event}");
    }
}

#[test]
fn explicit_lifecycle_ops_and_capture_input_work_over_socket() {
    let h = start_harness("lifecycle");
    let up = call(
        &h.socket,
        json!({
            "op": "stages.up",
            "id": "up",
            "owner": "agent-a",
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up["ok"], true, "{up}");
    assert_eq!(up["result"]["state"], "ready");
    let stages = call(
        &h.socket,
        json!({"op": "stages.show", "id": "show", "params": {"stage": "demo"}}),
    );
    assert_eq!(stages["ok"], true, "{stages}");
    assert_eq!(stages["result"]["state"], "ready");
    let shot = call(
        &h.socket,
        json!({
            "op": "shots.capture",
            "id": "shot",
            "owner": "agent-a",
            "params": {"stage": "demo", "selector": "screenshot"},
        }),
    );
    assert_eq!(shot["ok"], true, "{shot}");
    assert_eq!(shot["result"]["media_type"], "image/png");
    assert!(shot["result"]["artifact_path"]
        .as_str()
        .unwrap()
        .starts_with("captures/"));
    let click = call(
        &h.socket,
        json!({
            "op": "input.click",
            "id": "click",
            "owner": "agent-a",
            "params": {"stage": "demo", "x": 10, "y": 20},
        }),
    );
    assert_eq!(click["ok"], true, "{click}");
    assert_eq!(click["result"]["capability"], "pointer-input");
    assert_eq!(click["result"]["mechanism"], "fake-viewer-delivery");
    assert_eq!(click["result"]["observation_source"], "simulated");
    assert_eq!(click["result"]["delivered_events"], 1);
    let delivered: Vec<_> = h
        .platforms
        .iter()
        .flat_map(|platform| platform.snapshot().input_events)
        .collect();
    assert_eq!(
        delivered.len(),
        1,
        "fake backend must observe the input call"
    );
    assert_eq!(delivered[0].operation, "input.click");
    assert_eq!(delivered[0].action, json!({"x": 10, "y": 20}));
    let down = call(
        &h.socket,
        json!({
            "op": "stages.down",
            "id": "down",
            "owner": "agent-a",
            "params": {"stage": "demo"},
        }),
    );
    assert_eq!(down["ok"], true, "{down}");
    assert_eq!(down["result"]["state"], "down");
    let force = call(
        &h.socket,
        json!({
            "op": "stages.down",
            "id": "force",
            "owner": "agent-a",
            "params": {"stage": "demo", "force": true},
        }),
    );
    assert_eq!(force["ok"], false);
    assert_eq!(force["errors"][0]["code"], "policy.approval_required");
    assert_eq!(force["errors"][0]["class"], "policy_refusal");
}

#[test]
fn managed_tests_run_supports_detach_wait_cancel_timeout_and_matrix() {
    let h = start_harness("detach");
    let project = h.root.join("project");
    write_fixture(
        &project,
        &[
            (
                "tests/smoke.sh",
                "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
            ),
            (
                "tests/sleep.sh",
                "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nsleep 5\nexit 0\n",
            ),
        ],
    );
    let counter = h.root.join("counter.txt");
    let file = write_stagefile(&project, &counter, true);
    let matrix = call(
        &h.socket,
        json!({
            "op": "tests.run",
            "id": "matrix",
            "owner": "agent-a",
            "params": {
                "file": file.to_string_lossy(),
                "modes": ["shadow", "twin", "bare"],
                "test": "smoke",
                "wait": true,
            },
        }),
    );
    assert_eq!(matrix["ok"], true, "{matrix}");
    let parent_run_id = matrix["run_id"].as_str().unwrap().to_owned();
    let runs = matrix["result"]["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 3);
    for child in runs {
        let child_id = child["run_id"].as_str().unwrap();
        let child_shown = call(
            &h.socket,
            json!({"op": "runs.show", "id": "child-show", "params": {"run_id": child_id}}),
        );
        assert_eq!(child_shown["ok"], true, "{child_shown}");
        assert_eq!(child_shown["result"]["run_id"], child_id, "{child_shown}");
        assert_eq!(
            child_shown["result"]["parent_run_id"], parent_run_id,
            "{child_shown}"
        );
        assert_eq!(child_shown["result"]["owner"], "agent-a", "{child_shown}");
        assert_eq!(child_shown["result"]["result"], "pass", "{child_shown}");
    }
    let mut modes = Vec::new();
    let mut capability_keys: Vec<Vec<String>> = Vec::new();
    let mut available: Vec<Vec<String>> = Vec::new();
    for run in runs {
        assert_eq!(run["result"], "pass", "{run}");
        modes.push(run["mode"].as_str().unwrap().to_owned());
        let caps = run["capabilities"]
            .as_object()
            .unwrap_or_else(|| panic!("capabilities missing: {run}"));
        let mut keys: Vec<String> = caps.keys().cloned().collect();
        keys.sort();
        let mut available_caps = Vec::new();
        for (capability, result) in caps {
            assert!(
                result.get("available").is_none(),
                "capability result must be tri-state without boolean available: {result}"
            );
            match result["status"].as_str() {
                Some("available") => {
                    assert_eq!(
                        result["observation_source"], "simulated",
                        "fake capability {capability} in mode {} must be simulated: {result}",
                        run["mode"]
                    );
                    assert!(
                        result["fidelity"].is_null(),
                        "simulated capability {capability} in mode {} must use null fidelity: {result}",
                        run["mode"]
                    );
                    assert!(
                        result["mechanism"].as_str().is_some(),
                        "capability {capability} lacks mechanism: {result}"
                    );
                    available_caps.push(capability.clone());
                }
                Some("unavailable") => {
                    assert_eq!(
                        result["observation_source"], "simulated",
                        "fake unavailable capability {capability} in mode {} must be simulated: {result}",
                        run["mode"]
                    );
                    assert!(
                        result["reason"].as_str().is_some(),
                        "unavailable capability {capability} lacks reason: {result}"
                    );
                }
                other => panic!("unexpected capability status {other:?}: {result}"),
            }
        }
        for required in ["gui", "clipboard"] {
            assert_eq!(caps[required]["status"], "available", "{run}");
            assert_eq!(caps[required]["observation_source"], "simulated", "{run}");
            assert!(caps[required]["fidelity"].is_null(), "{run}");
        }
        available_caps.sort();
        assert_eq!(run["capability_results"], run["capabilities"]);
        capability_keys.push(keys);
        available.push(available_caps);
    }
    modes.sort();
    assert_eq!(modes, vec!["bare", "shadow", "twin"]);
    assert_eq!(capability_keys[0], capability_keys[1]);
    assert_eq!(capability_keys[1], capability_keys[2]);
    let isolation_only = [
        "isolated-session",
        "tcc-isolated",
        "full-sip",
        "bare-trim",
        "virtual-display",
    ];
    for index in 0..available.len() {
        for other in (index + 1)..available.len() {
            for capability in available[index].iter().chain(available[other].iter()) {
                let in_first = available[index].contains(capability);
                let in_second = available[other].contains(capability);
                if in_first != in_second {
                    assert!(
                        isolation_only.contains(&capability.as_str()),
                        "non-mode-dependent capability {capability} differed between modes"
                    );
                }
            }
        }
    }
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 3);

    let detached = call(
        &h.socket,
        json!({
            "op": "tests.run",
            "id": "detach",
            "owner": "agent-a",
            "params": {
                "file": file.to_string_lossy(),
                "mode": "twin",
                "test": "slow",
                "wait": false,
            },
        }),
    );
    assert_eq!(detached["ok"], true, "{detached}");
    assert_eq!(detached["result"]["state"], "running");
    let run_id = detached["result"]["run_id"].as_str().unwrap().to_owned();
    let wait_running = call(
        &h.socket,
        json!({"op": "runs.wait", "id": "wait", "params": {"run_id": run_id, "timeout_ms": 1}}),
    );
    assert_eq!(wait_running["ok"], true, "{wait_running}");
    let cancel_wrong_owner = call(
        &h.socket,
        json!({
            "op": "runs.cancel",
            "id": "cancel",
            "owner": "agent-b",
            "params": {"run_id": run_id},
        }),
    );
    assert_eq!(cancel_wrong_owner["ok"], false);
    assert_eq!(
        cancel_wrong_owner["errors"][0]["code"],
        "policy.lease_owner_mismatch"
    );
    let cancel = call(
        &h.socket,
        json!({
            "op": "runs.cancel",
            "id": "cancel-2",
            "owner": "agent-a",
            "params": {"run_id": run_id},
        }),
    );
    assert_eq!(cancel["ok"], false, "{cancel}");
    assert_eq!(cancel["errors"][0]["code"], "cancel.requested");
    assert_eq!(cancel["cleanup"]["verified"], true);

    let timeout = call(
        &h.socket,
        json!({
            "op": "tests.run",
            "id": "timeout",
            "owner": "agent-a",
            "params": {
                "file": file.to_string_lossy(),
                "mode": "twin",
                "test": "slow",
                "timeout_ms": 200,
                "wait": true,
            },
        }),
    );
    assert_eq!(timeout["ok"], false, "{timeout}");
    assert_eq!(timeout["errors"][0]["code"], "timeout.test");
    assert_eq!(timeout["errors"][0]["class"], "timeout");
    assert_eq!(timeout["cleanup"]["verified"], true);
}

#[test]
fn event_stream_supports_replay_subscription_heartbeat_end_and_cursor_expiry() {
    let h = start_harness_with("events", &[ModeId::Twin], |config| {
        config.limits.max_subscriptions = 2;
        config.limits.max_wait_ms = 5000;
        config.event_log.max_active_bytes = 600;
        config.event_log.max_archives = 1;
    });
    for index in 0..6 {
        let response = call(
            &h.socket,
            json!({
                "op": "approvals.request",
                "id": format!("approval-{index}"),
                "owner": "agent-a",
                "params": {"kind": "helper_action", "summary": format!("request {index} with padding text")},
            }),
        );
        assert_eq!(response["ok"], true, "{response}");
    }
    let listed = call(
        &h.socket,
        json!({"op": "events.list", "id": "list", "params": {}}),
    );
    assert_eq!(listed["ok"], true, "{listed}");
    let floor = listed["result"]["retained_from_seq"].as_u64().unwrap();
    assert!(
        floor > 1,
        "rotation should advance retained floor: {listed}"
    );
    let expired = call(
        &h.socket,
        json!({"op": "events.list", "id": "expired", "params": {"since_seq": 0}}),
    );
    assert_eq!(expired["ok"], false);
    assert_eq!(expired["errors"][0]["code"], "events.cursor_expired");
    assert_eq!(expired["errors"][0]["details"]["retained_from_seq"], floor);

    let (mut stream, mut reader) = connect(&h.socket);
    let hello_response = hello(&mut stream, &mut reader, 2);
    assert_eq!(hello_response["ok"], true);
    send(
        &mut stream,
        &json!({
            "op": "events.subscribe",
            "id": "sub",
            "params": {"since_seq": floor, "wait_ms": 150, "heartbeat_ms": 40},
        }),
    );
    let ack = read_line(&mut reader);
    assert_eq!(ack["type"], "ack");
    let mut saw_heartbeat = false;
    loop {
        let frame = read_line(&mut reader);
        match frame["type"].as_str().unwrap() {
            "heartbeat" => {
                saw_heartbeat = true;
                assert!(frame["next_seq"].as_u64().is_some());
            }
            "event" => assert!(frame["event"]["seq"].as_u64().is_some()),
            "end" => break,
            other => panic!("unexpected frame {other}: {frame}"),
        }
    }
    assert!(saw_heartbeat, "expected at least one heartbeat frame");

    let (mut stream, mut reader) = connect(&h.socket);
    let hello_response = hello(&mut stream, &mut reader, 2);
    assert_eq!(hello_response["ok"], true);
    send(
        &mut stream,
        &json!({
            "op": "events.subscribe",
            "id": "sub-live",
            "params": {"since_seq": h.inner().events.last_seq(), "wait_ms": 800, "heartbeat_ms": 200},
        }),
    );
    let ack = read_line(&mut reader);
    assert_eq!(ack["type"], "ack");
    let response = call(
        &h.socket,
        json!({
            "op": "approvals.request",
            "id": "live-approval",
            "owner": "agent-a",
            "params": {"kind": "helper_action", "summary": "live event"},
        }),
    );
    assert_eq!(response["ok"], true);
    let frame = read_line(&mut reader);
    assert_eq!(frame["type"], "event");
    assert_eq!(frame["event"]["type"], "approval.requested");
    drop(stream);
    let (mut stream, mut reader) = connect(&h.socket);
    let hello_response = hello(&mut stream, &mut reader, 2);
    assert_eq!(hello_response["ok"], true);
    send(
        &mut stream,
        &json!({
            "op": "events.subscribe",
            "id": "sub-2",
            "params": {"since_seq": h.inner().events.last_seq(), "wait_ms": 10},
        }),
    );
    assert_eq!(read_line(&mut reader)["type"], "ack");
    assert_eq!(read_line(&mut reader)["type"], "end");
}

#[test]
fn event_log_failure_fails_closed_before_mutation_side_effects() {
    let h = start_harness("failclosed");
    let events_path = h.roots.evidence_root.join("events.jsonl");
    if events_path.exists() {
        fs::remove_file(&events_path).unwrap();
    }
    fs::create_dir_all(&events_path).unwrap();
    let up = call(
        &h.socket,
        json!({
            "op": "stages.up",
            "id": "up",
            "owner": "agent-a",
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up["ok"], false, "{up}");
    assert_eq!(up["errors"][0]["code"], "daemon.event_log_unavailable");
    assert_eq!(up["errors"][0]["class"], "environment_failure");
    let approval = call(
        &h.socket,
        json!({
            "op": "approvals.request",
            "id": "approval",
            "owner": "agent-a",
            "params": {"kind": "helper_action", "summary": "must fail closed"},
        }),
    );
    assert_eq!(approval["ok"], false, "{approval}");
    assert_eq!(
        approval["errors"][0]["code"],
        "daemon.event_log_unavailable"
    );
    let showed = call(
        &h.socket,
        json!({"op": "stages.show", "id": "show", "params": {"stage": "demo"}}),
    );
    assert_eq!(showed["ok"], false);
    assert_eq!(showed["errors"][0]["code"], "config.stage_not_found");
}

#[test]
fn rate_limits_bound_subscriptions_and_input_ops() {
    let h = start_harness_with("rate", &[ModeId::Twin], |config| {
        config.limits.max_subscriptions = 1;
        config.limits.max_input_ops_per_sec = 2;
    });
    let (mut stream1, mut reader1) = connect(&h.socket);
    assert_eq!(hello(&mut stream1, &mut reader1, 2)["ok"], true);
    send(
        &mut stream1,
        &json!({
            "op": "events.subscribe",
            "id": "s1",
            "params": {"since_seq": 0, "wait_ms": 2000},
        }),
    );
    assert_eq!(read_line(&mut reader1)["type"], "ack");
    let limited_sub = call(
        &h.socket,
        json!({
            "op": "events.subscribe",
            "id": "s2",
            "params": {"since_seq": 0, "wait_ms": 100},
        }),
    );
    assert_eq!(limited_sub["ok"], false);
    assert_eq!(limited_sub["errors"][0]["code"], "daemon.rate_limited");
    assert!(
        limited_sub["errors"][0]["details"]["retry_after_ms"]
            .as_u64()
            .unwrap()
            >= 1
    );
    drop(stream1);

    let up = call(
        &h.socket,
        json!({
            "op": "stages.up",
            "id": "up",
            "owner": "agent-a",
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up["ok"], true, "{up}");
    for index in 0..2 {
        let click = call(
            &h.socket,
            json!({
                "op": "input.click",
                "id": format!("click-{index}"),
                "owner": "agent-a",
                "params": {"stage": "demo", "x": 1, "y": 2},
            }),
        );
        assert_eq!(click["ok"], true, "{click}");
    }
    let limited = call(
        &h.socket,
        json!({
            "op": "input.click",
            "id": "click-limited",
            "owner": "agent-a",
            "params": {"stage": "demo", "x": 1, "y": 2},
        }),
    );
    assert_eq!(limited["ok"], false);
    assert_eq!(limited["errors"][0]["code"], "daemon.rate_limited");
    assert!(
        limited["errors"][0]["details"]["retry_after_ms"]
            .as_u64()
            .unwrap()
            >= 1
    );
}

#[test]
fn slow_subscriber_is_disconnected_with_cursor_expired_and_expired_subscribe_fails_closed() {
    let h = start_harness_with("slow", &[ModeId::Twin], |config| {
        config.limits.max_subscriptions = 2;
        config.limits.max_wait_ms = 5000;
        config.limits.subscriber_queue_frames = 1;
        config.event_log.subscriber_queue_frames = 1;
    });
    let up = call(
        &h.socket,
        json!({
            "op": "stages.up",
            "id": "up",
            "owner": "agent-a",
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up["ok"], true, "{up}");
    let listed = call(
        &h.socket,
        json!({"op": "events.list", "id": "cursor", "params": {"limit": 200}}),
    );
    assert_eq!(listed["ok"], true, "{listed}");
    let cursor = listed["result"]["next_seq"].as_u64().unwrap();
    let (mut stream, mut reader) = connect(&h.socket);
    assert_eq!(hello(&mut stream, &mut reader, 2)["ok"], true);
    send(
        &mut stream,
        &json!({
            "op": "events.subscribe",
            "id": "slow",
            "params": {"since_seq": cursor, "wait_ms": 3000, "heartbeat_ms": 3000},
        }),
    );
    assert_eq!(read_line(&mut reader)["type"], "ack");
    let text = "x".repeat(300 * 1024);
    for attempt in 0..2 {
        let typed = call(
            &h.socket,
            json!({
                "op": "input.type",
                "id": format!("type-{attempt}"),
                "owner": "agent-a",
                "params": {"stage": "demo", "text": text},
            }),
        );
        assert_eq!(typed["ok"], true, "{typed}");
    }
    let mut saw_error = false;
    for _ in 0..20 {
        let frame = read_line(&mut reader);
        if frame["type"] == "error" {
            assert_eq!(frame["errors"][0]["code"], "events.cursor_expired");
            assert!(frame["retry_after_ms"].as_u64().is_some());
            saw_error = true;
            break;
        }
    }
    assert!(
        saw_error,
        "slow subscriber was not disconnected with cursor_expired"
    );
    drop(stream);

    // Initial cursor below the retained floor is rejected on subscribe.
    let h2 = start_harness_with("subscribe-expired", &[ModeId::Twin], |config| {
        config.event_log.max_active_bytes = 600;
        config.event_log.max_archives = 1;
    });
    for index in 0..6 {
        let response = call(
            &h2.socket,
            json!({
                "op": "approvals.request",
                "id": format!("approval-{index}"),
                "owner": "agent-a",
                "params": {"kind": "helper_action", "summary": format!("request {index} with padding text")},
            }),
        );
        assert_eq!(response["ok"], true);
    }
    let (mut stream, mut reader) = connect(&h2.socket);
    assert_eq!(hello(&mut stream, &mut reader, 2)["ok"], true);
    send(
        &mut stream,
        &json!({
            "op": "events.subscribe",
            "id": "expired-sub",
            "params": {"since_seq": 0, "wait_ms": 100},
        }),
    );
    let frame = read_line(&mut reader);
    assert_eq!(frame["type"], "error");
    assert_eq!(frame["errors"][0]["code"], "events.cursor_expired");
    let listed = call(
        &h2.socket,
        json!({"op": "events.list", "id": "listed", "params": {}}),
    );
    let floor = listed["result"]["retained_from_seq"].as_u64().unwrap();
    assert!(floor > 1, "{listed}");
    assert_eq!(frame["errors"][0]["details"]["retained_from_seq"], floor);
    assert_eq!(
        frame["errors"][0]["details"]["fresh_cursor"],
        floor.saturating_sub(1)
    );
}

#[test]
fn low_level_runs_start_requires_ready_stage_and_runs_tests_and_exec() {
    let h = start_harness("lowlevel");
    let project = h.root.join("project");
    write_fixture(
        &project,
        &[(
            "tests/smoke.sh",
            "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
        )],
    );
    let counter = h.root.join("counter.txt");
    let file = write_stagefile(&project, &counter, false);
    let not_ready = call(
        &h.socket,
        json!({
            "op": "runs.start",
            "id": "not-ready",
            "owner": "agent-a",
            "params": {"file": file.to_string_lossy(), "test": "smoke", "wait": true},
        }),
    );
    assert_eq!(not_ready["ok"], false, "{not_ready}");
    assert_eq!(not_ready["errors"][0]["code"], "session.not_up");
    assert_eq!(not_ready["errors"][0]["class"], "environment_failure");

    let up = call(
        &h.socket,
        json!({
            "op": "stages.up",
            "id": "up",
            "owner": "agent-a",
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up["ok"], true, "{up}");
    let started = call(
        &h.socket,
        json!({
            "op": "runs.start",
            "id": "low",
            "owner": "agent-a",
            "params": {
                "file": file.to_string_lossy(),
                "stage": "demo",
                "test": "smoke",
                "wait": true,
            },
        }),
    );
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["result"]["result"], "pass");
    assert_eq!(started["result"]["tests"][0]["status"], "pass");
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);
    let run_id = started["run_id"].as_str().unwrap();
    let shown = call(
        &h.socket,
        json!({"op": "runs.show", "id": "show", "params": {"run_id": run_id}}),
    );
    assert_eq!(shown["ok"], true, "{shown}");
    assert_eq!(shown["result"]["operation"], "runs.start");
    let exec = call(
        &h.socket,
        json!({
            "op": "runs.start",
            "id": "low-exec",
            "owner": "agent-a",
            "params": {
                "file": file.to_string_lossy(),
                "stage": "demo",
                "exec": {"argv": ["/bin/sh", "-c", "true"], "name": "noop"},
                "wait": true,
            },
        }),
    );
    assert_eq!(exec["ok"], true, "{exec}");
    assert_eq!(exec["result"]["result"], "pass");
    let down = call(
        &h.socket,
        json!({
            "op": "stages.down",
            "id": "down",
            "owner": "agent-a",
            "params": {"stage": "demo"},
        }),
    );
    assert_eq!(down["ok"], true, "{down}");
}

#[test]
fn oversized_protocol_frame_is_rejected_and_closed_without_mutation() {
    let h = start_harness_with("frame", &[ModeId::Twin], |config| {
        config.limits.max_request_bytes = 256;
    });
    let (mut stream, mut reader) = connect(&h.socket);
    assert_eq!(hello(&mut stream, &mut reader, 2)["ok"], true);
    let oversized = json!({
        "op": "stages.up",
        "id": "big",
        "owner": "agent-a",
        "params": {"stage": "demo", "mode": "twin", "padding": "x".repeat(1024)},
    });
    drop(stream.write_all(serde_json::to_string(&oversized).unwrap().as_bytes()));
    drop(stream.write_all(b"\n"));
    drop(stream.flush());
    let response = read_line(&mut reader);
    assert_eq!(response["ok"], false);
    assert_eq!(response["errors"][0]["code"], "request.invalid");
    let mut trailing = String::new();
    let read = std::io::Read::read_to_string(&mut reader, &mut trailing);
    assert!(
        read.is_err() || trailing.is_empty(),
        "oversized frame must close connection"
    );
}

#[test]
fn provenance_backend_identity_and_health_degrade_are_observable() {
    let h = start_harness("provenance");
    let health = call(
        &h.socket,
        json!({"op": "daemon.health", "id": "health", "params": {}}),
    );
    assert_eq!(health["ok"], true, "{health}");
    assert_eq!(health["backend"]["kind"], "fake");
    assert_eq!(health["backend"]["kind"], "fake");
    assert_eq!(health["backend_kind"], "fake");
    assert_eq!(health["result"]["backend"]["kind"], "fake");
    assert_eq!(health["result"]["backend_kind"], "fake");
    assert_eq!(health["result"]["status"], "ok");

    let lease_path = h.roots.host_lease_path();
    fs::write(&lease_path, "{}").unwrap();
    let claim_path = lease_path.with_file_name(".host.lease.json.lock");
    if claim_path.exists() {
        fs::remove_file(&claim_path).unwrap();
    }
    fs::create_dir_all(&claim_path).unwrap();
    let degraded = call(
        &h.socket,
        json!({"op": "daemon.health", "id": "health-degraded", "params": {}}),
    );
    assert_eq!(degraded["ok"], true, "{degraded}");
    assert_eq!(degraded["result"]["status"], "degraded", "{degraded}");
    assert_eq!(degraded["result"]["lease_status"], "error");
    fs::remove_dir_all(&claim_path).unwrap();
    fs::remove_file(&lease_path).unwrap();

    let events = call(
        &h.socket,
        json!({"op": "events.list", "id": "events", "params": {}}),
    );
    assert_eq!(events["ok"], true, "{events}");
    let started = events["result"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["type"] == "daemon.started")
        .expect("daemon.started event");
    assert_eq!(started["data"]["backend"]["kind"], "fake");
    for event in events["result"]["events"].as_array().unwrap() {
        assert_eq!(event["data"]["backend"]["kind"], "fake", "{event}");
        assert_eq!(event["data"]["backend_kind"], "fake", "{event}");
        assert_eq!(event["backend"]["kind"], "fake", "{event}");
    }
}

#[test]
fn manifest_requests_require_client_cwd_or_resolved_file() {
    let h = start_harness("manifest-location");
    let project = h.root.join("project");
    write_fixture(&project, &[]);
    let counter = h.root.join("counter.txt");
    let file = write_stagefile(&project, &counter, false);

    let no_location = call(
        &h.socket,
        json!({"op": "plan.resolve", "id": "no-location", "params": {}}),
    );
    assert_eq!(no_location["ok"], false, "{no_location}");
    assert_eq!(no_location["errors"][0]["code"], "request.invalid");
    assert_eq!(no_location["backend"]["kind"], "fake", "{no_location}");
    assert_eq!(no_location["backend_kind"], "fake", "{no_location}");

    let relative_file = call(
        &h.socket,
        json!({"op": "plan.resolve", "id": "relative", "params": {"file": "Stagefile.yaml"}}),
    );
    assert_eq!(relative_file["ok"], false, "{relative_file}");
    assert_eq!(relative_file["errors"][0]["code"], "request.invalid");

    let relative_cwd = call(
        &h.socket,
        json!({"op": "plan.resolve", "id": "bad-cwd", "params": {"cwd": "project"}}),
    );
    assert_eq!(relative_cwd["ok"], false, "{relative_cwd}");
    assert_eq!(relative_cwd["errors"][0]["code"], "request.invalid");

    let missing_cwd = call(
        &h.socket,
        json!({
            "op": "plan.resolve",
            "id": "missing-cwd",
            "params": {"cwd": h.root.join("does-not-exist").to_string_lossy()},
        }),
    );
    assert_eq!(missing_cwd["ok"], false, "{missing_cwd}");
    assert_eq!(missing_cwd["errors"][0]["code"], "config.usage_invalid");

    let resolved = call(
        &h.socket,
        json!({
            "op": "plan.resolve",
            "id": "resolved",
            "params": {"cwd": project.to_string_lossy()},
        }),
    );
    assert_eq!(resolved["ok"], true, "{resolved}");
    assert_eq!(resolved["result"]["name"], "demo");
    assert_eq!(resolved["backend"]["kind"], "fake", "{resolved}");
    assert_eq!(resolved["backend_kind"], "fake", "{resolved}");

    let from_file = call(
        &h.socket,
        json!({
            "op": "plan.resolve",
            "id": "from-file",
            "params": {"file": file.to_string_lossy()},
        }),
    );
    assert_eq!(from_file["ok"], true, "{from_file}");
    assert_eq!(from_file["result"]["name"], "demo");
}

#[test]
fn approvals_persist_with_wal_paginate_honestly_and_fail_closed_on_corruption() {
    let root = temp_root("approvals");
    let roots = EngineRoots::under(&root);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (factory, _platforms) = factory_for_modes(&[ModeId::Shadow, ModeId::Twin, ModeId::Bare]);
    let daemon = Daemon::new(
        roots.clone(),
        factory.clone(),
        clock.clone(),
        test_daemon_config(),
    )
    .unwrap();
    let running = daemon.start(None).unwrap();
    let socket = running.socket_path().to_path_buf();
    let second = Daemon::new(
        roots.clone(),
        factory.clone(),
        clock.clone(),
        test_daemon_config(),
    );
    assert!(
        second.is_err(),
        "singleton lock must reject a second daemon"
    );

    for index in 0..5 {
        let response = call(
            &socket,
            json!({
                "op": "approvals.request",
                "id": format!("approval-{index}"),
                "owner": "agent-a",
                "params": {"kind": "helper_action", "summary": format!("request {index}")},
            }),
        );
        assert_eq!(response["ok"], true, "{response}");
    }
    let wal_path = roots.state_root.join("approvals-daemon.wal");
    assert_eq!(
        fs::metadata(&wal_path).unwrap().len(),
        0,
        "approval writes must compact the WAL after publishing the snapshot"
    );
    let snapshot_path = roots.state_root.join("approvals-daemon.json");
    assert!(snapshot_path.exists(), "approval snapshot must exist");
    let first_page = call(
        &socket,
        json!({"op": "approvals.list", "id": "page-1", "params": {"limit": 2}}),
    );
    assert_eq!(first_page["ok"], true, "{first_page}");
    let page_one = first_page["result"]["approvals"].as_array().unwrap();
    assert_eq!(page_one.len(), 2);
    assert_eq!(first_page["result"]["has_more"], true);
    let cursor = first_page["result"]["next_cursor"]
        .as_str()
        .expect("next cursor")
        .to_owned();
    let second_page = call(
        &socket,
        json!({
            "op": "approvals.list",
            "id": "page-2",
            "params": {"limit": 2, "cursor": cursor},
        }),
    );
    assert_eq!(second_page["ok"], true, "{second_page}");
    let page_two = second_page["result"]["approvals"].as_array().unwrap();
    assert_eq!(page_two.len(), 2);
    assert!(!page_one.iter().any(|item| page_two.contains(item)));
    running.stop();

    let daemon = Daemon::new(
        roots.clone(),
        factory.clone(),
        clock.clone(),
        test_daemon_config(),
    )
    .unwrap();
    let running = daemon.start(None).unwrap();
    let socket = running.socket_path().to_path_buf();
    let listed = call(
        &socket,
        json!({"op": "approvals.list", "id": "after-restart", "params": {}}),
    );
    assert_eq!(listed["ok"], true, "{listed}");
    assert_eq!(listed["result"]["approvals"].as_array().unwrap().len(), 5);
    running.stop();

    let corrupt = roots.state_root.join("approvals-daemon.json");
    fs::write(&corrupt, "not valid json").unwrap();
    let failed = Daemon::new(
        roots.clone(),
        factory.clone(),
        clock.clone(),
        test_daemon_config(),
    );
    assert!(failed.is_err(), "corrupt approval store must fail closed");
    fs::remove_file(&corrupt).unwrap();
    let wal = roots.state_root.join("approvals-daemon.wal");
    fs::write(&wal, "{\"schema_version\":99,\"record\":{}}\n").unwrap();
    let failed = Daemon::new(
        roots.clone(),
        factory.clone(),
        clock.clone(),
        test_daemon_config(),
    );
    assert!(
        failed.is_err(),
        "invalid approval WAL schema must fail closed"
    );
    fs::write(
        &wal,
        "{\"schema_version\":1,\"record\":{\"id\":\"x\"}}\n{\"schema_version\":1",
    )
    .unwrap();
    let failed = Daemon::new(
        roots.clone(),
        factory.clone(),
        clock.clone(),
        test_daemon_config(),
    );
    assert!(failed.is_err(), "truncated approval WAL must fail closed");
    let record = json!({
        "id": "bounded-wal",
        "kind": "helper_action",
        "summary": "bounded replay",
        "stage": null,
        "mode": null,
        "requester": "agent-a",
        "status": "pending",
        "created_at_unix": 1,
    });
    let line = format!(
        "{{\"schema_version\":1,\"record\":{}}}\n",
        serde_json::to_string(&record).unwrap()
    );
    let mut many = String::new();
    for _ in 0..(1024 + 1) {
        many.push_str(&line);
    }
    assert!(many.len() < 1024 * 1024);
    fs::write(&wal, many).unwrap();
    let failed = Daemon::new(
        roots.clone(),
        factory.clone(),
        clock.clone(),
        test_daemon_config(),
    );
    assert!(
        failed.is_err(),
        "approval WAL replay must be bounded by line count"
    );
    fs::write(&wal, vec![b' '; 1024 * 1024 + 1]).unwrap();
    let failed = Daemon::new(roots.clone(), factory, clock, test_daemon_config());
    assert!(
        failed.is_err(),
        "approval WAL replay must be bounded by bytes"
    );
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn failed_idempotent_mutation_replays_recorded_failure_without_reexecution() {
    let h = start_harness("failed-replay");
    let project = h.root.join("project");
    write_fixture(
        &project,
        &[(
            "tests/smoke.sh",
            "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 1\n",
        )],
    );
    let counter = h.root.join("counter.txt");
    let file = write_stagefile(&project, &counter, false);
    let request = json!({
        "op": "tests.run",
        "id": "run-fail",
        "owner": "agent-a",
        "idempotency_key": "fail-key",
        "params": {
            "file": file.to_string_lossy(),
            "mode": "twin",
            "test": "smoke",
            "wait": true,
        },
    });
    let first = call(&h.socket, request.clone());
    assert_eq!(first["ok"], false, "{first}");
    let code = first["errors"][0]["code"].clone();
    assert_eq!(first["backend"]["kind"], "fake");
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);
    let mut replay_request = request;
    replay_request["id"] = json!("run-fail-replay");
    let replay = call(&h.socket, replay_request);
    assert_eq!(replay["ok"], false, "{replay}");
    assert_eq!(replay["replayed"], true, "{replay}");
    assert_eq!(replay["errors"][0]["code"], code, "{replay}");
    assert_eq!(
        fs::read_to_string(&counter).unwrap().lines().count(),
        1,
        "failed idempotent replay must not re-execute"
    );
}

#[test]
fn limit_schemas_reject_zero_and_socket_binding_is_ownership_safe() {
    let h = start_harness("limits-socket");
    for (op, params) in [
        ("events.list", json!({"limit": 0})),
        ("runs.list", json!({"limit": 0})),
        ("approvals.list", json!({"limit": 0})),
        ("evidence.list", json!({"limit": 0})),
    ] {
        let response = call(
            &h.socket,
            json!({"op": op, "id": format!("limit-{op}"), "params": params}),
        );
        assert_eq!(response["ok"], false, "{op}: {response}");
        assert_eq!(response["errors"][0]["code"], "request.invalid", "{op}");
    }
    let root = temp_root("socket-safety");
    let roots = EngineRoots::under(&root);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (factory, _platforms) = factory_for_modes(&[ModeId::Twin]);
    let non_socket_root = temp_root("socket-file");
    let non_socket_roots = EngineRoots::under(&non_socket_root);
    let non_socket_path = non_socket_roots.runtime_root.join("control.sock");
    fs::create_dir_all(non_socket_path.parent().unwrap()).unwrap();
    fs::write(&non_socket_path, "not a socket").unwrap();
    let daemon = Daemon::new(
        non_socket_roots,
        factory.clone(),
        clock.clone(),
        test_daemon_config(),
    )
    .unwrap();
    let err = daemon.start(Some(non_socket_path.clone())).err().unwrap();
    assert_eq!(err.code, stage_core::error::ErrorCode::HostIoError);
    assert!(
        non_socket_path.is_file(),
        "non-socket path must not be removed"
    );

    let socket_path = roots.runtime_root.join("control.sock");
    fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
    let stale = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
    drop(stale);
    assert!(socket_path.exists());
    let daemon = Daemon::new(
        roots.clone(),
        factory.clone(),
        clock.clone(),
        test_daemon_config(),
    )
    .unwrap();
    let running = daemon.start(Some(socket_path.clone())).unwrap();
    assert!(!socket_path.exists() || UnixStream::connect(&socket_path).is_ok());
    running.stop();
    assert!(
        !socket_path.exists(),
        "owned socket must be removed on exit"
    );

    let live_root = temp_root("socket-live");
    let live_roots = EngineRoots::under(&live_root);
    let live_path = live_roots.runtime_root.join("control.sock");
    fs::create_dir_all(live_path.parent().unwrap()).unwrap();
    let live_listener = std::os::unix::net::UnixListener::bind(&live_path).unwrap();
    let daemon = Daemon::new(live_roots, factory, clock, test_daemon_config()).unwrap();
    let err = daemon.start(Some(live_path.clone())).err().unwrap();
    assert_eq!(err.code, stage_core::error::ErrorCode::DaemonBusy);
    assert!(UnixStream::connect(&live_path).is_ok());
    drop(live_listener);
    stage_testkit::cleanup_temp_root(&root);
    stage_testkit::cleanup_temp_root(&non_socket_root);
    stage_testkit::cleanup_temp_root(&live_root);
}

#[test]
fn interrupted_mutation_intent_is_resolved_to_terminal_failure_on_startup() {
    use stage_engine::journal::{IdempotencyScope, Journal, JournalEntry, JournalEvent};
    let root = temp_root("pending-mutation");
    let roots = EngineRoots::under(&root);
    let project = root.join("project");
    write_fixture(
        &project,
        &[(
            "tests/smoke.sh",
            "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
        )],
    );
    let counter = root.join("counter.txt");
    let file = write_stagefile(&project, &counter, false);
    let peer_uid = stage_platform::unix::current_uid().unwrap();
    let scope = IdempotencyScope::new(peer_uid, "tests.run", "pending-key");
    let params = json!({
        "file": file.to_string_lossy(),
        "modes": ["twin", "shadow"],
        "wait": true,
    });
    let params_hash = stage_core::api::idempotency_params_hash(&params);
    let journal = Journal::new(roots.journal_path());
    journal
        .append_synced(&JournalEntry::new(
            100,
            "mut-pending",
            JournalEvent::MutationIntent {
                scope: scope.clone(),
                params_hash,
                run_id: None,
                stage: None,
                mode: None,
            },
        ))
        .unwrap();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (factory, _platforms) = factory_for_modes(&[ModeId::Shadow, ModeId::Twin, ModeId::Bare]);
    let daemon = Daemon::new(roots.clone(), factory, clock, test_daemon_config()).unwrap();
    let running = daemon.start(None).unwrap();
    let socket = running.socket_path().to_path_buf();
    let journal = Journal::new(roots.journal_path());
    assert!(journal.pending_mutations().unwrap().is_empty());
    assert!(journal.idempotency_record(&scope).unwrap().is_some());
    let replay = call(
        &socket,
        json!({
            "op": "tests.run",
            "id": "replay-pending",
            "owner": "agent-a",
            "idempotency_key": "pending-key",
            "params": params,
        }),
    );
    assert_eq!(replay["ok"], false, "{replay}");
    assert_eq!(replay["replayed"], true, "{replay}");
    assert_eq!(
        replay["errors"][0]["code"], "daemon.state_stale",
        "{replay}"
    );
    assert_eq!(
        replay["errors"][0]["details"]["status"], "failed",
        "{replay}"
    );
    assert_eq!(
        replay["errors"][0]["details"]["recoverable"], false,
        "{replay}"
    );
    assert!(
        !counter.exists(),
        "interrupted mutation must not re-execute"
    );
    running.stop();
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn input_type_delivers_exact_text_and_unsupported_backend_returns_capability_error() {
    let h = start_harness("input-text");
    let up = call(
        &h.socket,
        json!({"op":"stages.up","id":"up","owner":"agent-a","params":{"stage":"demo","mode":"twin"}}),
    );
    assert_eq!(up["ok"], true, "{up}");
    let text = "hello, 世界";
    let typed = call(
        &h.socket,
        json!({
            "op": "input.type",
            "id": "type",
            "owner": "agent-a",
            "params": {"stage": "demo", "text": text},
        }),
    );
    assert_eq!(typed["ok"], true, "{typed}");
    assert_eq!(typed["result"]["action"]["text"], text, "{typed}");
    assert_eq!(typed["result"]["delivered_events"], 1, "{typed}");
    assert_eq!(
        typed["result"]["observation_source"], "simulated",
        "{typed}"
    );
    assert!(typed["result"]["fidelity"].is_null(), "{typed}");
    let events: Vec<_> = h
        .platforms
        .iter()
        .flat_map(|platform| platform.snapshot().input_events)
        .collect();
    assert_eq!(events.len(), 1, "fake must observe input.type");
    assert_eq!(events[0].operation, "input.type");
    assert_eq!(events[0].action["text"], text);
    let down = call(
        &h.socket,
        json!({"op":"stages.down","id":"down","owner":"agent-a","params":{"stage":"demo"}}),
    );
    assert_eq!(down["ok"], true, "{down}");

    let h2 = start_harness("input-unsupported");
    for platform in &h2.platforms {
        let mut faults = platform.faults();
        faults.unsupported_input = true;
        platform.set_faults(faults);
    }
    let up = call(
        &h2.socket,
        json!({"op":"stages.up","id":"up","owner":"agent-a","params":{"stage":"demo","mode":"twin"}}),
    );
    assert_eq!(up["ok"], true, "{up}");
    for (op, id, params, capability) in [
        (
            "input.click",
            "click",
            json!({"stage": "demo", "x": 1, "y": 2}),
            "pointer-input",
        ),
        (
            "input.type",
            "type",
            json!({"stage": "demo", "text": "unsupported text"}),
            "input-unicode",
        ),
    ] {
        let unsupported = call(
            &h2.socket,
            json!({
                "op": op,
                "id": id,
                "owner": "agent-a",
                "params": params,
            }),
        );
        assert_eq!(unsupported["ok"], false, "{op}: {unsupported}");
        assert_eq!(
            unsupported["errors"][0]["code"], "capability.mode_unavailable",
            "{op}: {unsupported}"
        );
        assert_eq!(
            unsupported["errors"][0]["details"]["capability"], capability,
            "{op}: {unsupported}"
        );
        assert_eq!(
            unsupported["errors"][0]["details"]["operation"], op,
            "{op}: {unsupported}"
        );
    }
}

#[test]
fn same_idempotency_key_across_tests_run_and_stages_up_is_independent() {
    let h = start_harness("cross-op-key");
    let project = h.root.join("project");
    write_fixture(
        &project,
        &[(
            "tests/smoke.sh",
            "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
        )],
    );
    let counter = h.root.join("counter.txt");
    let file = write_stagefile(&project, &counter, false);
    let key = "shared-across-ops";
    let test_params = json!({
        "file": file.to_string_lossy(),
        "mode": "twin",
        "wait": true,
    });
    let test = call(
        &h.socket,
        json!({
            "op": "tests.run",
            "id": "test",
            "owner": "agent-a",
            "idempotency_key": key,
            "params": test_params,
        }),
    );
    assert_eq!(test["ok"], true, "{test}");
    assert_eq!(test["operation"], "tests.run", "{test}");
    assert!(test.get("replayed").is_none(), "{test}");
    assert_eq!(test["result"]["result"], "pass", "{test}");
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);
    let up = call(
        &h.socket,
        json!({
            "op": "stages.up",
            "id": "up",
            "owner": "agent-a",
            "idempotency_key": key,
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up["ok"], true, "{up}");
    assert_eq!(up["operation"], "stages.up", "{up}");
    assert!(up.get("replayed").is_none(), "{up}");

    let up_replay = call(
        &h.socket,
        json!({
            "op": "stages.up",
            "id": "up-replay",
            "owner": "agent-a",
            "idempotency_key": key,
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up_replay["ok"], true, "{up_replay}");
    assert_eq!(up_replay["operation"], "stages.up", "{up_replay}");
    assert_eq!(up_replay["replayed"], true, "{up_replay}");

    let test_replay = call(
        &h.socket,
        json!({
            "op": "tests.run",
            "id": "test-replay",
            "owner": "agent-a",
            "idempotency_key": key,
            "params": test_params,
        }),
    );
    assert_eq!(test_replay["ok"], true, "{test_replay}");
    assert_eq!(test_replay["operation"], "tests.run", "{test_replay}");
    assert_eq!(test_replay["replayed"], true, "{test_replay}");
    assert_eq!(test_replay["run_id"], test["run_id"], "{test_replay}");
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);
}

#[test]
fn each_interrupted_pending_operation_recovers_its_own_envelope() {
    use stage_engine::journal::{IdempotencyScope, Journal, JournalEntry, JournalEvent};
    let root = temp_root("multi-pending");
    let roots = EngineRoots::under(&root);
    let peer_uid = stage_platform::unix::current_uid().unwrap();
    let journal = Journal::new(roots.journal_path());
    let entries = [
        (
            "pending-a",
            100,
            IdempotencyScope::new(peer_uid, "tests.run", "pending-a"),
            json!({"modes": ["twin", "shadow"], "wait": true}),
        ),
        (
            "pending-b",
            101,
            IdempotencyScope::new(peer_uid, "stages.reset", "pending-b"),
            json!({"stage": "demo", "force": false}),
        ),
    ];
    for (op_id, ts, scope, params) in &entries {
        journal
            .append_synced(&JournalEntry::new(
                *ts,
                *op_id,
                JournalEvent::MutationIntent {
                    scope: scope.clone(),
                    params_hash: stage_core::api::idempotency_params_hash(params),
                    run_id: None,
                    stage: None,
                    mode: None,
                },
            ))
            .unwrap();
    }
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (factory, _platforms) = factory_for_modes(&[ModeId::Shadow, ModeId::Twin, ModeId::Bare]);
    let daemon = Daemon::new(roots.clone(), factory, clock, test_daemon_config()).unwrap();
    let running = daemon.start(None).unwrap();
    let socket = running.socket_path().to_path_buf();
    assert!(Journal::new(roots.journal_path())
        .pending_mutations()
        .unwrap()
        .is_empty());
    for (op_id, _, _, params) in &entries {
        let key = match op_id {
            &"pending-a" => "pending-a",
            _ => "pending-b",
        };
        let operation = if key == "pending-a" {
            "tests.run"
        } else {
            "stages.reset"
        };
        let replay = call(
            &socket,
            json!({
                "op": operation,
                "id": format!("replay-{key}"),
                "owner": "agent-a",
                "idempotency_key": key,
                "params": params,
            }),
        );
        assert_eq!(replay["ok"], false, "{replay}");
        assert_eq!(replay["replayed"], true, "{replay}");
        assert_eq!(replay["operation"], operation, "{replay}");
        assert_eq!(
            replay["errors"][0]["code"], "daemon.state_stale",
            "{replay}"
        );
        assert_eq!(
            replay["errors"][0]["details"]["operation"], operation,
            "{replay}"
        );
        assert_eq!(replay["errors"][0]["details"]["key"], key, "{replay}");
        assert_eq!(replay["errors"][0]["details"]["op_id"], *op_id, "{replay}");
    }
    running.stop();
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn doctor_reports_middle_event_log_corruption_and_unknown_ops_are_stamped() {
    let h = start_harness("doctor-events-corrupt");
    let up = call(
        &h.socket,
        json!({
            "op": "stages.up",
            "id": "up",
            "owner": "agent-a",
            "params": {"stage": "demo", "mode": "twin"},
        }),
    );
    assert_eq!(up["ok"], true, "{up}");
    let unknown = call(
        &h.socket,
        json!({"op": "does.not.exist", "id": "unknown", "params": {}}),
    );
    assert_eq!(unknown["ok"], false, "{unknown}");
    assert_eq!(unknown["backend"]["kind"], "fake", "{unknown}");
    assert_eq!(unknown["backend_kind"], "fake", "{unknown}");
    let path = h.roots.evidence_root.join("events.jsonl");
    let text = fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    assert!(lines.len() >= 3, "{lines:?}");
    lines[1] = String::from("{\"schema_version\":2,\"corrupt\":true}");
    let mut corrupted = lines.join("\n");
    corrupted.push('\n');
    fs::write(&path, corrupted).unwrap();
    let doctor = call(
        &h.socket,
        json!({"op": "doctor", "id": "doctor", "params": {"offline": true}}),
    );
    assert_eq!(doctor["ok"], false, "{doctor}");
    let checks = doctor["result"]["checks"].as_array().unwrap();
    let events_check = checks
        .iter()
        .find(|check| check["id"] == "events.parse")
        .unwrap_or_else(|| panic!("missing events.parse in {doctor}"));
    assert_eq!(events_check["status"], "fail", "{events_check}");
    assert_eq!(
        events_check["code"], "daemon.event_log_unavailable",
        "{events_check}"
    );
}

#[test]
fn fake_backend_refuses_native_fidelity_requirements() {
    let h = start_harness("fake-native-requirement");
    let project = h.root.join("project");
    write_fixture(
        &project,
        &[(
            "tests/smoke.sh",
            "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
        )],
    );
    let counter = h.root.join("counter.txt");
    let file = project.join("Stagefile.yaml");
    fs::write(
        &file,
        format!(
            r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
environment:
  locale: en_US.UTF-8
  timezone: UTC
  keyboard_layout: US
  fixture_home: ./fixtures/profile
  env:
    COUNTER_FILE: {}
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
    requires:
      - capability: gui
        fidelity: native
"#,
            counter.to_string_lossy()
        ),
    )
    .unwrap();
    let response = call(
        &h.socket,
        json!({
            "op": "tests.run",
            "id": "native",
            "owner": "agent-a",
            "params": {
                "file": file.to_string_lossy(),
                "mode": "twin",
                "wait": true,
            },
        }),
    );
    assert_eq!(response["ok"], false, "{response}");
    assert_eq!(
        response["errors"][0]["code"], "capability.missing",
        "{response}"
    );
    let missing = &response["errors"][0]["details"]["missing"][0];
    assert_eq!(missing["required_fidelity"], "native", "{response}");
    assert!(missing["observed_fidelity"].is_null(), "{response}");
    assert_eq!(missing["observation_source"], "simulated", "{response}");
    assert!(
        missing["reason"]
            .as_str()
            .unwrap_or("")
            .contains("simulated"),
        "{response}"
    );
    assert!(
        !counter.exists(),
        "native refusal must happen before execution"
    );
}

#[test]
fn real_chmod_failure_recovers_in_process_or_reports_recovery_required() {
    struct RestoreMode {
        path: PathBuf,
    }
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ignored = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
        }
    }
    let request = |file: &Path, id: &str| {
        json!({
            "op": "tests.run",
            "id": id,
            "owner": "agent-a",
            "params": {
                "file": file.to_string_lossy(),
                "mode": "twin",
                "test": "smoke",
                "wait": true,
            },
        })
    };
    let doctor_check = |doctor: &Value, id: &str| {
        doctor["result"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["id"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("missing {id} check in {doctor}"))
    };

    // Failure -> restore permissions -> next operation reconciles in-process and succeeds.
    let h = start_harness("chmod-recover");
    let project = h.root.join("project");
    write_fixture(
        &project,
        &[(
            "tests/smoke.sh",
            "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
        )],
    );
    let counter = h.root.join("counter.txt");
    let file = write_stagefile(&project, &counter, false);
    let initial = call(&h.socket, request(&file, "initial"));
    assert_eq!(initial["ok"], true, "{initial}");
    let stages_dir = h.roots.state_root.join("stages");
    assert!(stages_dir.is_dir());
    let probe = stages_dir.join(".permission-probe");
    fs::set_permissions(&stages_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let guard = RestoreMode {
        path: stages_dir.clone(),
    };
    if fs::write(&probe, b"x").is_ok() {
        let _ignored = fs::remove_file(&probe);
        drop(guard);
        eprintln!("not run: daemon chmod recovery check skipped: chmod 0500 directory is writable");
        return;
    }
    let failed = call(&h.socket, request(&file, "failed"));
    assert_eq!(failed["ok"], false, "{failed}");
    assert_eq!(failed["errors"][0]["code"], "host.io_error", "{failed}");
    assert!(!Journal::new(h.roots.journal_path())
        .pending_operations()
        .unwrap()
        .is_empty());
    assert!(h.roots.host_lease_path().exists());
    fs::set_permissions(&stages_dir, fs::Permissions::from_mode(0o700)).unwrap();
    drop(guard);
    let recovered = call(&h.socket, request(&file, "recovered"));
    assert_eq!(recovered["ok"], true, "{recovered}");
    assert_eq!(recovered["result"]["result"], "pass", "{recovered}");
    assert!(Journal::new(h.roots.journal_path())
        .pending_operations()
        .unwrap()
        .is_empty());
    assert!(!h.roots.host_lease_path().exists());
    let doctor = call(
        &h.socket,
        json!({"op": "doctor", "id": "doctor-ok", "params": {"offline": true}}),
    );
    assert_eq!(doctor["ok"], true, "{doctor}");
    drop(h);

    // Failure -> keep permissions -> next op refuses with daemon.recovery_required,
    // doctor fails with remediation, health is degraded; restore still recovers.
    let h = start_harness("chmod-stuck");
    let project = h.root.join("project");
    write_fixture(
        &project,
        &[(
            "tests/smoke.sh",
            "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
        )],
    );
    let counter = h.root.join("counter.txt");
    let file = write_stagefile(&project, &counter, false);
    let initial = call(&h.socket, request(&file, "initial"));
    assert_eq!(initial["ok"], true, "{initial}");
    let stages_dir = h.roots.state_root.join("stages");
    assert!(stages_dir.is_dir());
    fs::set_permissions(&stages_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let _guard = RestoreMode {
        path: stages_dir.clone(),
    };
    let failed = call(&h.socket, request(&file, "failed"));
    assert_eq!(failed["ok"], false, "{failed}");
    assert_eq!(failed["errors"][0]["code"], "host.io_error", "{failed}");
    let pending = Journal::new(h.roots.journal_path())
        .pending_operations()
        .unwrap();
    assert_eq!(pending.len(), 1, "{pending:?}");
    let pending_op = pending[0].op_id.clone();

    let refused = call(&h.socket, request(&file, "refused"));
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(
        refused["errors"][0]["code"], "daemon.recovery_required",
        "{refused}"
    );
    assert_eq!(refused["errors"][0]["class"], "environment_failure");
    assert_eq!(
        refused["errors"][0]["details"]["op_id"],
        Value::String(pending_op.clone()),
        "{refused}"
    );
    assert_eq!(
        refused["errors"][0]["details"]["boundary"], "runtime.view.save",
        "{refused}"
    );
    assert_eq!(
        refused["errors"][0]["details"]["stage"], "demo",
        "{refused}"
    );
    assert_eq!(refused["errors"][0]["retryable"], true, "{refused}");

    let doctor = call(
        &h.socket,
        json!({"op": "doctor", "id": "doctor-stuck", "params": {"offline": true}}),
    );
    assert_eq!(doctor["ok"], false, "{doctor}");
    assert_eq!(
        doctor["errors"][0]["code"], "daemon.recovery_required",
        "{doctor}"
    );
    let pending_check = doctor_check(&doctor, "recovery.state");
    assert_eq!(pending_check["status"], "fail", "{pending_check}");
    assert_eq!(
        pending_check["code"], "daemon.recovery_required",
        "{pending_check}"
    );
    assert!(
        pending_check.get("remediation").is_some(),
        "{pending_check}"
    );
    let lease_check = doctor_check(&doctor, "lease.state");
    assert_eq!(lease_check["status"], "fail", "{lease_check}");
    assert_eq!(
        lease_check["code"], "daemon.recovery_required",
        "{lease_check}"
    );
    assert!(lease_check.get("remediation").is_some(), "{lease_check}");
    let health = call(
        &h.socket,
        json!({"op": "daemon.health", "id": "health-stuck", "params": {}}),
    );
    assert_eq!(health["ok"], true, "{health}");
    assert_eq!(health["result"]["status"], "degraded", "{health}");
    assert!(
        health["result"]["pending_recovery_ops"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "{health}"
    );
    assert_eq!(health["result"]["lease_stale"], true, "{health}");

    fs::set_permissions(&stages_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let recovered = call(&h.socket, request(&file, "recovered-after-stuck"));
    assert_eq!(recovered["ok"], true, "{recovered}");
    assert_eq!(recovered["result"]["result"], "pass", "{recovered}");
    assert!(Journal::new(h.roots.journal_path())
        .pending_operations()
        .unwrap()
        .is_empty());
    assert!(!h.roots.host_lease_path().exists());
    let doctor = call(
        &h.socket,
        json!({"op": "doctor", "id": "doctor-recovered", "params": {"offline": true}}),
    );
    assert_eq!(doctor["ok"], true, "{doctor}");
    let health = call(
        &h.socket,
        json!({"op": "daemon.health", "id": "health-recovered", "params": {}}),
    );
    assert_eq!(health["ok"], true, "{health}");
    assert_eq!(health["result"]["status"], "ok", "{health}");
    let _ = pending_op;
}

#[test]
fn doctor_warns_when_live_flock_holder_is_alive_past_ttl() {
    let h = start_harness("lease-ttl-diagnostic");
    let lease = HostLease::new(h.roots.host_lease_path());
    lease
        .acquire(
            "alpha:op-old",
            "op-old",
            "demo",
            "stage.test",
            1,
            1,
            &SystemProcessProbe,
        )
        .unwrap();
    let doctor = call(
        &h.socket,
        json!({"op": "doctor", "id": "doctor-ttl", "params": {"offline": true}}),
    );
    assert_eq!(doctor["ok"], true, "{doctor}");
    let lease_check = doctor["result"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "lease.state")
        .expect("lease.state check");
    assert_eq!(lease_check["status"], "warn", "{lease_check}");
    assert_eq!(
        lease_check["code"], "policy.lease_conflict",
        "{lease_check}"
    );
    assert!(
        lease_check["message"]
            .as_str()
            .unwrap_or_default()
            .contains("holder alive past TTL"),
        "{lease_check}"
    );
    assert_eq!(lease_check["details"]["past_ttl"], true, "{lease_check}");
    lease.release("alpha:op-old", "op-old").unwrap();
    let clean = call(
        &h.socket,
        json!({"op": "doctor", "id": "doctor-clean", "params": {"offline": true}}),
    );
    assert_eq!(clean["ok"], true, "{clean}");
    let lease_check = clean["result"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "lease.state")
        .expect("lease.state check");
    assert_eq!(lease_check["status"], "pass", "{lease_check}");
}

#[test]
fn health_snapshot_refreshes_on_cadence_in_single_file() {
    use std::time::{Duration, Instant};

    fn collect_health_files(root: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(root) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_health_files(&path, out);
            } else if path.file_name().and_then(|name| name.to_str()) == Some("health.json") {
                out.push(path);
            }
        }
    }

    let h = start_harness("health-cadence");
    let health_path = h.roots.state_root.join("health.json");
    assert!(health_path.is_file());
    let sentinel = "{\"status\":\"cadence-sentinel\"}";
    fs::write(&health_path, sentinel).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut refreshed = String::new();
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(&health_path) {
            if text != sentinel {
                refreshed = text;
                break;
            }
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "poll the observable health.json rewrite produced by the 5s cadence thread"
        )]
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        !refreshed.is_empty(),
        "health snapshot was not refreshed by the 5s background cadence"
    );
    let value: Value = serde_json::from_str(&refreshed).unwrap();
    assert_eq!(value["status"], "ok", "{value}");
    assert_eq!(value["backend"]["kind"], "fake");
    assert_eq!(value["schema_version"], 1);
    let mut files = Vec::new();
    collect_health_files(&h.root, &mut files);
    assert_eq!(files.len(), 1, "expected one health.json, found {files:?}");
    assert_eq!(
        fs::canonicalize(&files[0]).unwrap(),
        fs::canonicalize(&health_path).unwrap()
    );
    let rpc = call(
        &h.socket,
        json!({"op": "daemon.health", "id": "health-single", "params": {}}),
    );
    assert_eq!(rpc["ok"], true, "{rpc}");
    assert_eq!(rpc["result"]["status"], "ok", "{rpc}");
    let mut files_after = Vec::new();
    collect_health_files(&h.root, &mut files_after);
    assert_eq!(files_after.len(), 1, "{files_after:?}");
}

#[test]
fn health_does_not_claim_ok_when_runtime_locks_are_unreadable() {
    let h = start_harness("health-runtime-lock-unreadable");
    let locks = h.roots.runtime_root.join("locks");
    fs::create_dir_all(&locks).unwrap();
    let lock_path = locks.join("stage-demo.lock");
    fs::write(
        &lock_path,
        r#"{"schema_version":1,"name":"stage-demo","owner":"owner:op","op_id":"op-1","pid":1,"acquired_at_unix":1}"#,
    )
    .unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o000)).unwrap();
    let health = call(
        &h.socket,
        json!({"op": "daemon.health", "id": "health-unreadable-lock", "params": {}}),
    );
    let status = health["result"]["status"].as_str().unwrap_or("");
    assert_ne!(status, "ok", "{health}");
    assert!(
        health["result"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| {
                let text = serde_json::to_string(check).unwrap_or_default();
                text.contains("<TMP>")
                    && text.contains("runtime lock")
                    && (check["status"] == "fail" || check["status"] == "not_checked")
            }),
        "{health}"
    );
    let doctor = call(
        &h.socket,
        json!({"op": "doctor.run", "id": "doctor-unreadable-lock", "params": {"offline": true}}),
    );
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
    // Doctor check inspection must expose the same path-aware lock failure (redacted at the
    // daemon API boundary like every other response).
    assert_eq!(doctor["ok"], false, "{doctor}");
    let doctor_text = serde_json::to_string(&doctor).unwrap_or_default();
    assert!(doctor_text.contains("<TMP>"), "{doctor}");
    assert!(
        !doctor_text.contains(&locks.to_string_lossy().into_owned()),
        "{doctor}"
    );
}

#[test]
fn health_doctor_responses_and_persisted_health_are_redacted_at_api_boundary() {
    let root = temp_root("health-redaction");
    let roots = EngineRoots::under(&root);
    let redactor = Redactor::for_single_user("local-user", &root.to_string_lossy())
        .with_accounts(
            vec![format!("/Users/{}", "fixture-account")],
            vec![String::from("fixture-account")],
        )
        .with_known_secrets(&[String::from("zebra-quartz-7788")]);
    let config = DaemonConfig {
        redactor: Some(redactor),
        ..test_daemon_config()
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (factory, platforms) = factory_for_modes(&[ModeId::Twin]);
    let daemon = Daemon::new(roots.clone(), factory, clock, config).unwrap();
    let running = daemon.start(None).unwrap();
    let socket = running.socket_path().to_path_buf();
    let h = Harness {
        root,
        roots: roots.clone(),
        running: Some(running),
        socket,
        platforms,
    };
    let stages = h.roots.state_root.join("stages");
    fs::create_dir_all(&stages).unwrap();
    fs::write(
        stages.join("demo.json"),
        serde_json::to_string(&json!({
            "schema_version": 1,
            "stage": "demo",
            "state": "up",
            "epoch": 1,
            "active_op": null,
            "viewer": {
                "generation": 1,
                "owner_pid": null,
                "connected_since": 1_790_000_000u64,
                "capture_ok": true
            },
            "last_error": {
                "code": "host.io_error",
                "step": "probe",
                "message": "fixture-account zebra-quartz-7788",
                "retryable": false
            },
            "updated_at_unix": 1_790_000_000u64
        }))
        .unwrap(),
    )
    .unwrap();
    let lease_path = roots.host_lease_path();
    if let Some(parent) = lease_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(
        &lease_path,
        serde_json::to_string(&json!({
            "schema_version": 1,
            "owner": "fixture-account",
            "op_id": "op-zebra-quartz-7788",
            "stage": "demo",
            "scope": "host",
            "reason": "fixture-account zebra-quartz-7788",
            "pid": 4242,
            "acquired_at_unix": 1_790_000_000u64,
            "expires_at_unix": 1_790_000_600u64
        }))
        .unwrap(),
    )
    .unwrap();
    let locks = h.roots.runtime_root.join("locks");
    fs::create_dir_all(&locks).unwrap();
    fs::write(
        locks.join("stage-fixture-account-zebra-quartz-7788.lock"),
        serde_json::to_string(&json!({
            "schema_version": 1,
            "name": "stage-fixture-account-zebra-quartz-7788",
            "owner": "fixture-account",
            "op_id": "op-zebra-quartz-7788",
            "pid": 4242,
            "acquired_at_unix": 1_790_000_000u64
        }))
        .unwrap(),
    )
    .unwrap();
    let root_text = h.root.to_string_lossy().into_owned();
    let forbidden = [root_text.as_str(), "fixture-account", "zebra-quartz-7788"];
    let health = call(
        &h.socket,
        json!({"op": "daemon.health", "id": "health-redacted", "params": {}}),
    );
    assert_eq!(health["ok"], true, "{health}");
    let health_text = serde_json::to_string(&health).unwrap();
    for needle in forbidden {
        assert!(
            !health_text.contains(needle),
            "health response leaked {needle}: {health_text}"
        );
    }
    assert!(health_text.contains("<HOME>"), "{health_text}");
    assert!(health_text.contains("<USER>"), "{health_text}");
    assert!(health_text.contains("<REDACTED>"), "{health_text}");
    let persisted = fs::read_to_string(h.roots.state_root.join("health.json")).unwrap();
    for needle in forbidden {
        assert!(
            !persisted.contains(needle),
            "persisted health leaked {needle}: {persisted}"
        );
    }
    assert!(persisted.contains("<HOME>"), "{persisted}");
    assert!(persisted.contains("<USER>"), "{persisted}");
    assert!(persisted.contains("<REDACTED>"), "{persisted}");
    let doctor = call(
        &h.socket,
        json!({"op": "doctor", "id": "doctor-redacted", "params": {"offline": true}}),
    );
    let doctor_text = serde_json::to_string(&doctor).unwrap();
    for needle in forbidden {
        assert!(
            !doctor_text.contains(needle),
            "doctor response leaked {needle}: {doctor_text}"
        );
    }
    assert!(doctor_text.contains("<HOME>"), "{doctor_text}");
    assert!(doctor_text.contains("<USER>"), "{doctor_text}");
    assert!(doctor_text.contains("<REDACTED>"), "{doctor_text}");
}

fn read_health(h: &Harness) -> Value {
    let text = fs::read_to_string(h.roots.state_root.join("health.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Harness with a manual clock and a cadence long enough that the background thread never
/// runs during a test; every cadence step is driven through `health_cadence_tick`.
fn start_manual_cadence_harness(name: &str) -> (Harness, Arc<stage_testkit::FakeClock>) {
    start_manual_cadence_harness_with(name, |_| {})
}

fn start_manual_cadence_harness_with(
    name: &str,
    prepare: impl FnOnce(&EngineRoots),
) -> (Harness, Arc<stage_testkit::FakeClock>) {
    let root = temp_root(name);
    let roots = EngineRoots::under(&root);
    prepare(&roots);
    stage_testkit::assert_short_socket_path(&roots.runtime_root.join("control.sock"));
    let fake = Arc::new(stage_testkit::FakeClock::new(1_800_000_000));
    let clock: Arc<dyn Clock> = fake.clone();
    let config = DaemonConfig {
        health_refresh_ms: 60_000,
        evidence_rescan_ms: 120_000,
        ..test_daemon_config()
    };
    let (factory, platforms) = factory_for_modes(&[ModeId::Twin]);
    let daemon = Daemon::new(roots.clone(), factory, clock, config).unwrap();
    let running = daemon.start(None).unwrap();
    let socket = running.socket_path().to_path_buf();
    (
        Harness {
            root,
            roots,
            running: Some(running),
            socket,
            platforms,
        },
        fake,
    )
}

#[test]
fn health_cadence_is_o1_for_evidence_and_rescans_only_on_the_slow_interval() {
    let (h, fake) = start_manual_cadence_harness_with("hscale", |roots| {
        let scratch = roots.evidence_root.join("scratch");
        fs::create_dir_all(&scratch).unwrap();
        for index in 0..1000u32 {
            fs::write(scratch.join(format!("item-{index:04}")), b"x").unwrap();
        }
    });
    let inner = h.inner();
    let scans_at_start = inner.evidence_scan_count.load(Ordering::SeqCst);
    for _ in 0..25 {
        fake.advance_ms(1_000);
        inner.health_cadence_tick().unwrap();
    }
    assert_eq!(
        inner.evidence_scan_count.load(Ordering::SeqCst),
        scans_at_start,
        "cadence ticks inside the slow interval must not rescan evidence"
    );
    // The slower validated interval triggers exactly one rescan.
    fake.advance_ms(120_000);
    inner.health_cadence_tick().unwrap();
    assert_eq!(
        inner.evidence_scan_count.load(Ordering::SeqCst),
        scans_at_start + 1
    );
    inner.health_cadence_tick().unwrap();
    assert_eq!(
        inner.evidence_scan_count.load(Ordering::SeqCst),
        scans_at_start + 1
    );
}

#[test]
fn health_cadence_observes_in_place_runtime_lock_chmod_as_unhealthy() {
    let (h, _fake) = start_manual_cadence_harness("health-lock-chmod");
    let inner = h.inner();
    let locks = h.roots.runtime_root.join("locks");
    fs::create_dir_all(&locks).unwrap();
    let lock_path = locks.join("stage-chmod.lock");
    fs::write(
        &lock_path,
        r#"{"schema_version":1,"name":"stage-chmod","owner":"owner:op","op_id":"op-1","pid":1,"acquired_at_unix":1}"#,
    )
    .unwrap();
    // Hold the OS lock so the file is a live, healthy lock; liveness is flock only.
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    held.try_lock().unwrap();
    inner.health_cadence_tick().unwrap();
    assert_eq!(read_health(&h)["status"], "ok");
    // In-place change: no directory entry is added or removed.
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o000)).unwrap();
    inner.health_cadence_tick().unwrap();
    let unhealthy = read_health(&h);
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
    held.unlock().unwrap();
    assert_eq!(unhealthy["status"], "unhealthy", "{unhealthy}");
    assert_eq!(unhealthy["locks_ok"], false, "{unhealthy}");
    assert!(
        serde_json::to_string(&unhealthy)
            .unwrap()
            .contains("runtime lock"),
        "{unhealthy}"
    );
}

#[test]
fn health_refresh_failure_persists_unhealthy_record_with_reason() {
    let (h, _fake) = start_manual_cadence_harness("health-refresh-failure");
    let inner = h.inner();
    inner.health_cadence_tick().unwrap();
    assert_eq!(read_health(&h)["status"], "ok");
    let stages = h.roots.state_root.join("stages");
    fs::create_dir_all(&stages).unwrap();
    fs::write(stages.join("demo.json"), "not valid json").unwrap();
    let error = inner.health_cadence_tick().unwrap_err();
    let unhealthy = read_health(&h);
    assert_eq!(unhealthy["status"], "unhealthy", "{unhealthy}");
    assert_eq!(
        unhealthy["refresh_error"]["code"],
        error.code.as_str(),
        "{unhealthy}"
    );
    assert!(
        unhealthy["reason"].as_str().unwrap().contains("corrupt"),
        "{unhealthy}"
    );
    let check = unhealthy["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "daemon.health")
        .expect("health failure check");
    assert_eq!(check["status"], "fail", "{unhealthy}");
    assert_eq!(unhealthy["stale_after_ms"], 120_000, "{unhealthy}");
    fs::remove_file(stages.join("demo.json")).unwrap();
    inner.health_cadence_tick().unwrap();
    assert_eq!(read_health(&h)["status"], "ok");
}

#[test]
fn external_evidence_tamper_surfaces_on_deep_health_not_between_rescans() {
    let (h, fake) = start_manual_cadence_harness("health-full-rescan");
    let inner = h.inner();
    inner.health_cadence_tick().unwrap();
    let scratch = h.roots.evidence_root.join("scratch-external");
    fs::write(&scratch, b"x").unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o000)).unwrap();
    fake.advance_ms(1_000);
    inner.health_cadence_tick().unwrap();
    assert_eq!(
        read_health(&h)["status"],
        "ok",
        "tamper is detected on the slow rescan, not every cadence"
    );
    fake.advance_ms(120_000);
    inner.health_cadence_tick().unwrap();
    let unhealthy = read_health(&h);
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(unhealthy["status"], "unhealthy", "{unhealthy}");
    let check = unhealthy["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "evidence")
        .expect("evidence check");
    assert_eq!(check["status"], "fail", "{unhealthy}");
    assert!(
        check["details"]["invalid"]
            .as_array()
            .is_some_and(|items| !items.is_empty()),
        "{unhealthy}"
    );
    // `deep` forces the rescan immediately.
    let healed = inner.refresh_health_snapshot_deep(true).unwrap();
    assert_eq!(healed["status"], "ok", "{healed}");
}

#[test]
fn invalid_health_intervals_are_rejected() {
    let root = temp_root("health-bad-interval");
    let roots = EngineRoots::under(&root);
    let cleanup_root = root.clone();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (factory, _platforms) = factory_for_modes(&[ModeId::Twin]);
    let config = DaemonConfig {
        health_refresh_ms: 5_000,
        evidence_rescan_ms: 1_000,
        ..test_daemon_config()
    };
    let result = Daemon::new(roots, factory, clock, config);
    fs::remove_dir_all(&cleanup_root).unwrap();
    let error = result
        .err()
        .expect("rescan interval below cadence must be rejected");
    assert_eq!(error.code, stage_core::error::ErrorCode::ConfigUsageInvalid);
}

fn inventory_of(h: &Harness) -> staged::daemon::EvidenceInventory {
    serde_json::from_str(
        &fs::read_to_string(h.roots.state_root.join("evidence-inventory.json")).unwrap(),
    )
    .unwrap()
}

fn restart(h: &mut Harness, clock: Arc<dyn Clock>) {
    h.running.take().unwrap().stop();
    let config = DaemonConfig {
        health_refresh_ms: 60_000,
        evidence_rescan_ms: 120_000,
        ..test_daemon_config()
    };
    let (factory, platforms) = factory_for_modes(&[ModeId::Twin]);
    let daemon = Daemon::new(h.roots.clone(), factory, clock, config).unwrap();
    let running = daemon.start(None).unwrap();
    h.socket = running.socket_path().to_path_buf();
    h.running = Some(running);
    h.platforms = platforms;
}

#[test]
fn inventory_deltas_do_not_rescan_and_cost_is_independent_of_bundle_count() {
    let (h, _fake) = start_manual_cadence_harness_with("inv-delta", |roots| {
        for index in 0..10_000u32 {
            let dir = roots
                .evidence_root
                .join(format!("runs/twin/bulk-{index:05}"));
            fs::create_dir_all(&dir).unwrap();
        }
    });
    let inner = h.inner();
    let before = inventory_of(&h);
    assert_eq!(before.bundles, 10_000, "{before:?}");
    let scans = inner.evidence_scan_count.load(Ordering::SeqCst);
    // One new bundle, one pin-file write and one export-sized file: three tracked deltas.
    let bundle = h.roots.evidence_root.join("runs/twin/bulk-new");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("run.json"), b"{}").unwrap();
    inner.note_bundle_dir(&bundle);
    let pins = h.roots.evidence_root.join("pins.json");
    let pins_before = staged::daemon::DaemonInner::evidence_file_len(&pins);
    fs::write(&pins, b"{\"pins\":[]}").unwrap();
    inner.note_file_changed(&pins, pins_before);
    let after = inventory_of(&h);
    assert_eq!(after.bundles, 10_001);
    assert_eq!(after.twin, 10_001);
    assert!(after.bytes >= before.bytes + 11, "{after:?} vs {before:?}");
    assert!(after.generation >= before.generation + 2);
    assert_eq!(
        inner.evidence_scan_count.load(Ordering::SeqCst),
        scans,
        "tracked mutations must not scan the evidence tree"
    );
    for _ in 0..5 {
        inner.health_cadence_tick().unwrap();
    }
    assert_eq!(inner.evidence_scan_count.load(Ordering::SeqCst), scans);
}

#[test]
fn untracked_mutation_marks_dirty_and_exactly_one_serialized_rescan_clears_it() {
    let (h, _fake) = start_manual_cadence_harness("inv-dirty");
    let inner = h.inner();
    let scans = inner.evidence_scan_count.load(Ordering::SeqCst);
    inner.note_evidence_mutated();
    assert!(inventory_of(&h).dirty);
    inner.health_cadence_tick().unwrap();
    assert_eq!(inner.evidence_scan_count.load(Ordering::SeqCst), scans + 1);
    assert!(!inventory_of(&h).dirty);
    inner.health_cadence_tick().unwrap();
    assert_eq!(inner.evidence_scan_count.load(Ordering::SeqCst), scans + 1);
}

#[test]
fn persisted_inventory_is_loaded_on_restart_only_when_it_still_matches() {
    let (mut h, fake) = start_manual_cadence_harness_with("inv-restart", |roots| {
        fs::create_dir_all(roots.evidence_root.join("runs/twin/placeholder")).unwrap();
    });
    let first = inventory_of(&h);
    assert_eq!(first.bundles, 1);
    let clock: Arc<dyn Clock> = fake.clone();
    restart(&mut h, clock.clone());
    assert_eq!(
        h.inner().evidence_scan_count.load(Ordering::SeqCst),
        0,
        "a valid persisted inventory must be loaded, not rescanned"
    );
    assert_eq!(inventory_of(&h).bundles, 1);
    // The tree changed behind the daemon's back: the counts disagree, so rescan.
    h.running.take().unwrap().stop();
    fs::create_dir_all(h.roots.evidence_root.join("runs/twin/sneaked-in")).unwrap();
    // restart() stops `running`, so put a stopped daemon's slot back first.
    let config = DaemonConfig {
        health_refresh_ms: 60_000,
        evidence_rescan_ms: 120_000,
        ..test_daemon_config()
    };
    let (factory, platforms) = factory_for_modes(&[ModeId::Twin]);
    let daemon = Daemon::new(h.roots.clone(), factory, clock, config).unwrap();
    let running = daemon.start(None).unwrap();
    h.socket = running.socket_path().to_path_buf();
    h.running = Some(running);
    h.platforms = platforms;
    assert_eq!(h.inner().evidence_scan_count.load(Ordering::SeqCst), 1);
    assert_eq!(inventory_of(&h).bundles, 2);
}
