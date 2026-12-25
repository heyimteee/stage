#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap MCP fixture transport and temp roots"
    )
)]

use serde_json::{json, Value};
use stage_core::mode::ModeId;
use stage_engine::platform::{Clock, SystemClock};
use stage_engine::roots::EngineRoots;
use staged::daemon::{Daemon, DaemonConfig};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;

struct McpHarness {
    root: PathBuf,
    _root_guard: stage_test_support::ShortTempRoot,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    daemon: Option<staged::daemon::RunningDaemon>,
}

impl Drop for McpHarness {
    fn drop(&mut self) {
        let _ignored = self.child.kill();
        let _ignored = self.child.wait();
        if let Some(daemon) = self.daemon.take() {
            daemon.stop();
        }
    }
}

fn factory() -> staged::daemon::PlatformFactory {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut bundles = BTreeMap::new();
    for mode in [ModeId::Twin, ModeId::Shadow, ModeId::Bare] {
        let platform = stage_testkit::FakePlatform::matrix_with_clock(mode, clock.clone());
        bundles.insert(mode, platform.bundle());
    }
    let bundles = Arc::new(bundles);
    Arc::new(move |mode| {
        bundles.get(&mode).cloned().ok_or_else(|| {
            stage_core::error::StageError::new(
                stage_core::error::ErrorCode::CapabilityModeUnavailable,
                stage_core::error::Phase::Preflight,
                "mode unavailable",
            )
        })
    })
}

fn start_mcp(name: &str) -> McpHarness {
    start_mcp_with(name, |_root, _config| {})
}

fn start_mcp_with(_name: &str, configure: impl FnOnce(&Path, &mut DaemonConfig)) -> McpHarness {
    let root_guard = stage_test_support::short_temp_root().unwrap();
    let root = root_guard.path().to_path_buf();
    let roots = EngineRoots::under(&root);
    stage_testkit::assert_short_socket_path(&roots.runtime_root.join("control.sock"));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    fs::create_dir_all(root.join("config")).unwrap();
    fs::write(
        root.join("config/stage.toml"),
        format!(
            "[mac]\nssh_host = \"lab-host\"\nvnc_host = \"192.0.2.10\"\nvnc_port = 5900\nconsole_user = \"fixture-account\"\nlab_dir = \"dev/stage-lab\"\n[stage]\nname = \"demo\"\naccount = \"stage-user\"\nuid = 502\nsecret_file = \"{}\"\nshared = \"/Users/Shared/demo-lab\"\nevidence = \"{}\"\n[shadow]\nenabled = false\n",
            root.join("secret.txt").display(),
            root.join("evidence").display()
        ),
    )
    .unwrap();
    fs::write(root.join("secret.txt"), "zebra-quartz-7788\n").unwrap();
    let config_path = root.join("config/stage.toml");
    let mut config = DaemonConfig {
        redactor: Some(
            stage_core::redact::Redactor::for_single_user(
                "fixture-account",
                "/tmp/stage-fixture-home",
            )
            .unwrap()
            .with_known_secrets(&[String::from("zebra-quartz-7788")]),
        ),
        ..DaemonConfig::default()
    };
    configure(&root, &mut config);
    let daemon = Daemon::new(roots, factory(), clock, config).unwrap();
    let running = daemon.start(None).unwrap();
    let socket = running.socket_path().to_path_buf();
    let mut child = Command::new(env!("CARGO_BIN_EXE_stage-mcp"))
        .args(["serve", "--stdio", "--socket"])
        .arg(&socket)
        .arg("--config")
        .arg(&config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    McpHarness {
        root,
        _root_guard: root_guard,
        child,
        stdin,
        stdout,
        daemon: Some(running),
    }
}

impl McpHarness {
    fn send(&mut self, value: Value) {
        let text = serde_json::to_string(&value).unwrap();
        self.stdin.write_all(text.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim()).unwrap()
    }

    fn call_tool(&mut self, id: u64, name: &str, arguments: Value) -> Value {
        self.request(
            id,
            "tools/call",
            json!({"name": name, "arguments": arguments}),
        )
    }
}

fn all_tools(h: &mut McpHarness) -> Vec<Value> {
    let mut tools = Vec::new();
    let mut cursor: Option<String> = None;
    let mut id = 10;
    loop {
        let params = match &cursor {
            Some(cursor) => json!({"cursor": cursor}),
            None => json!({}),
        };
        let response = h.request(id, "tools/list", params);
        id += 1;
        let result = &response["result"];
        let page = result["tools"].as_array().unwrap();
        assert!(!page.is_empty());
        tools.extend(page.iter().cloned());
        match result.get("nextCursor").and_then(Value::as_str) {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    tools
}

fn write_fixture(project: &Path) -> PathBuf {
    fs::create_dir_all(project.join("tests")).unwrap();
    fs::create_dir_all(project.join("fixtures/profile")).unwrap();
    fs::write(project.join("fixtures/profile/prefs.txt"), "seed\n").unwrap();
    let script = project.join("tests/smoke.sh");
    fs::write(
        &script,
        "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let stagefile = project.join("Stagefile.yaml");
    fs::write(
        &stagefile,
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
    COUNTER_FILE: ./counter.txt
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
    requires: [gui, clipboard]
"#,
    )
    .unwrap();
    stagefile
}

#[test]
fn mcp_stdio_initialize_tools_pagination_schemas_annotations_and_exclusions() {
    let _watchdog = stage_test_support::test_watchdog!();
    let mut h = start_mcp("conformance");
    let init = h.request(
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "conformance", "version": "1.0"},
        }),
    );
    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(init["result"]["serverInfo"]["name"], "stage-mcp");
    assert_eq!(
        init["result"]["capabilities"]["tools"]["listChanged"],
        false
    );
    h.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let pong = h.request(2, "ping", json!({}));
    assert_eq!(pong["result"], json!({}));

    let tools = all_tools(&mut h);
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for required in [
        "stage_modes",
        "stage_plan",
        "stage_doctor",
        "stage_status",
        "stage_up",
        "stage_test",
        "stage_run_wait",
        "stage_cancel",
        "stage_down",
        "stage_shot",
        "stage_click",
        "stage_type",
        "stage_key",
        "stage_logs",
        "stage_events",
        "stage_evidence_list",
        "stage_evidence_show",
        "stage_evidence_verify",
        "stage_evidence_artifacts",
        "stage_evidence_measurements",
        "stage_metrics",
    ] {
        assert!(
            names.contains(&required),
            "missing tool {required}: {names:?}"
        );
    }
    for excluded in [
        "stage_exec",
        "stage_run",
        "stage_approvals_list",
        "stage_approvals_request",
        "stage_approvals_approve",
        "stage_approvals_deny",
        "stage_helper_apply",
        "stage_sip_set",
        "stage_down_force",
    ] {
        assert!(
            !names.contains(&excluded),
            "excluded tool present: {excluded}"
        );
    }
    assert!(
        tools.len() < 30,
        "expected pagination across at least two pages"
    );
    for tool in &tools {
        assert!(tool["inputSchema"].is_object(), "{tool}");
        assert!(tool["outputSchema"].is_object(), "{tool}");
        assert_eq!(tool["annotations"]["openWorldHint"], false, "{tool}");
        assert!(tool["annotations"]["readOnlyHint"].is_boolean(), "{tool}");
        assert!(
            tool["annotations"]["destructiveHint"].is_boolean(),
            "{tool}"
        );
        assert!(tool["annotations"]["idempotentHint"].is_boolean(), "{tool}");
    }
    let down = tools
        .iter()
        .find(|tool| tool["name"] == "stage_down")
        .unwrap();
    assert_eq!(down["annotations"]["destructiveHint"], true);
    let modes = tools
        .iter()
        .find(|tool| tool["name"] == "stage_modes")
        .unwrap();
    assert_eq!(modes["annotations"]["readOnlyHint"], true);
    assert_eq!(
        modes["outputSchema"]["$defs"]["capabilityResult"]["properties"]["status"]["enum"],
        json!(["available", "unavailable", "unprobed"])
    );
    assert!(
        modes["outputSchema"]["properties"]["result"]["properties"]["capability_results"]
            .is_object()
    );
    let test_tool = tools
        .iter()
        .find(|tool| tool["name"] == "stage_test")
        .unwrap();
    assert!(
        test_tool["outputSchema"]["properties"]["result"]["properties"]["capability_results"]
            .is_object()
    );

    let invalid = h.call_tool(20, "stage_click", json!({"x": 1}));
    assert_eq!(invalid["error"]["code"], -32602, "{invalid}");
    let excluded_call = h.call_tool(21, "stage_exec", json!({"script": "echo hi"}));
    assert_eq!(excluded_call["error"]["code"], -32601, "{excluded_call}");
    let force = h.call_tool(22, "stage_down", json!({"force": true}));
    assert_eq!(force["error"]["code"], -32602, "{force}");
    let owner = h.call_tool(23, "stage_up", json!({"owner": "spoofed"}));
    assert_eq!(owner["error"]["code"], -32602, "{owner}");
    assert!(owner["error"]["message"]
        .as_str()
        .unwrap()
        .contains("derived server-side"));
    let approval = h.call_tool(
        24,
        "stage_approvals_request",
        json!({"kind": "helper_action", "summary": "no approvals via MCP"}),
    );
    assert_eq!(approval["error"]["code"], -32601, "{approval}");

    let doctor = tools
        .iter()
        .find(|tool| tool["name"] == "stage_doctor")
        .unwrap();
    let props = doctor["inputSchema"]["properties"].as_object().unwrap();
    assert!(!props.contains_key("fix"), "{doctor}");
    assert!(!props.contains_key("bundle"), "{doctor}");
    for excluded_arg in ["fix", "bundle"] {
        let call = h.call_tool(
            25,
            "stage_doctor",
            json!({ excluded_arg: if excluded_arg == "fix" { json!(true) } else { json!("out.tar.gz") } }),
        );
        assert_eq!(call["error"]["code"], -32602, "{excluded_arg}: {call}");
    }
    for excluded_tool in ["doctor.fix", "doctor.bundle"] {
        let call = h.call_tool(26, excluded_tool, json!({}));
        assert_eq!(call["error"]["code"], -32601, "{excluded_tool}: {call}");
    }
}

#[test]
fn mcp_tools_call_shared_envelopes_managed_run_and_structured_errors() {
    let _watchdog = stage_test_support::test_watchdog!();
    let mut h = start_mcp("tools");
    h.request(
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}}),
    );
    let modes = h.call_tool(2, "stage_modes", json!({}));
    assert_eq!(modes["result"]["isError"], false, "{modes}");
    let envelope = &modes["result"]["structuredContent"];
    assert_eq!(envelope["schema_version"], 1);
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["operation"], "modes.list");
    assert_eq!(envelope["protocol_version"], 2);
    assert!(envelope["result"]["modes"].is_array());

    let bad_plan = h.call_tool(
        3,
        "stage_plan",
        json!({"file": "/definitely/not/a/Stagefile.yaml"}),
    );
    assert_eq!(bad_plan["result"]["isError"], true, "{bad_plan}");
    let envelope = &bad_plan["result"]["structuredContent"];
    assert_eq!(envelope["ok"], false);
    assert!(envelope["errors"][0]["code"]
        .as_str()
        .unwrap()
        .starts_with("config."));
    assert!(envelope["errors"][0]["remediation"].is_object());
    assert_eq!(envelope["error_code"], "error");
    assert!(bad_plan["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("failed"));

    let project = h.root.join("project");
    let stagefile = write_fixture(&project);
    let run = h.call_tool(
        4,
        "stage_test",
        json!({
            "file": stagefile.to_string_lossy(),
            "mode": "twin",
            "test": "smoke",
            "wait": true,
        }),
    );
    assert_eq!(run["result"]["isError"], false, "{run}");
    let envelope = &run["result"]["structuredContent"];
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["operation"], "tests.run");
    assert_eq!(envelope["result"]["work_result"], "pass");
    let run_id = envelope["run_id"].as_str().unwrap().to_owned();

    let evidence = h.call_tool(5, "stage_evidence_list", json!({"limit": 10}));
    assert_eq!(evidence["result"]["isError"], false, "{evidence}");
    let listings = evidence["result"]["structuredContent"]["result"]["runs"]
        .as_array()
        .unwrap();
    assert!(listings
        .iter()
        .any(|item| item["run_id"] == run_id.as_str()));

    let shown = h.call_tool(6, "stage_evidence_show", json!({"id": run_id}));
    assert_eq!(shown["result"]["isError"], false, "{shown}");
    assert_eq!(
        shown["result"]["structuredContent"]["result"]["verified"],
        true
    );

    let events = h.call_tool(7, "stage_events", json!({"run_id": run_id}));
    assert_eq!(events["result"]["isError"], false, "{events}");
    assert!(events["result"]["structuredContent"]["result"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["type"] == "run.finalized"));

    let verified = h.call_tool(11, "stage_evidence_verify", json!({"id": run_id}));
    assert_eq!(verified["result"]["isError"], false, "{verified}");
    assert_eq!(
        verified["result"]["structuredContent"]["result"]["verified"],
        true
    );
    let artifacts = h.call_tool(
        12,
        "stage_evidence_artifacts",
        json!({"id": run_id, "verify": true}),
    );
    assert_eq!(artifacts["result"]["isError"], false, "{artifacts}");
    assert!(artifacts["result"]["structuredContent"]["result"]["artifacts"].is_array());
    let measurements = h.call_tool(13, "stage_evidence_measurements", json!({"id": run_id}));
    assert_eq!(measurements["result"]["isError"], false, "{measurements}");
    assert!(
        measurements["result"]["structuredContent"]["result"]["measurements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["quality"] == "not_measured")
    );
    let metrics = h.call_tool(14, "stage_metrics", json!({}));
    assert_eq!(metrics["result"]["isError"], false, "{metrics}");
    assert_eq!(
        metrics["result"]["structuredContent"]["result"]["local_only"],
        true
    );
    let denied = h.call_tool(15, "stage_evidence_list", json!({"include_visual": true}));
    assert_eq!(denied["error"]["code"], -32602, "{denied}");
    for forbidden in [
        "stage_evidence_prune",
        "stage_evidence_pin",
        "stage_evidence_import",
        "stage_evidence_export",
    ] {
        let call = h.call_tool(16, forbidden, json!({}));
        assert_eq!(call["error"]["code"], -32601, "{forbidden}: {call}");
    }

    let approval = h.call_tool(
        8,
        "stage_approvals_request",
        json!({"kind": "helper_action", "summary": "needs human review", "stage": "demo"}),
    );
    assert_eq!(approval["error"]["code"], -32601, "{approval}");
    let list = h.call_tool(9, "stage_approvals_list", json!({}));
    assert_eq!(list["error"]["code"], -32601, "{list}");

    let down_error = h.call_tool(10, "stage_down", json!({"stage": "demo"}));
    assert_eq!(down_error["result"]["isError"], false, "{down_error}");
}

#[test]
fn mcp_structured_content_redacts_configured_account_secret_and_paths() {
    let _watchdog = stage_test_support::test_watchdog!();
    use stage_core::redact::Redactor;
    let mut h = start_mcp_with("redaction", |root, config| {
        config.redactor = Some(
            Redactor::for_single_user("local-user", &root.to_string_lossy())
                .unwrap()
                .with_accounts(
                    vec![format!("/{}/{}", "Users", "fixture-account")],
                    vec![String::from("fixture-account")],
                )
                .with_known_secrets(&[String::from("zebra-quartz-7788")]),
        );
    });
    h.request(
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "redaction", "version": "1.0"},
        }),
    );
    let roots = EngineRoots::under(&h.root);
    let stages = roots.state_root.join("stages");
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
    let locks = roots.runtime_root.join("locks");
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
    for (id, tool) in [(2u64, "stage_status"), (3u64, "stage_doctor")] {
        let response = h.call_tool(id, tool, json!({}));
        let text = serde_json::to_string(&response).unwrap();
        for needle in forbidden {
            assert!(!text.contains(needle), "{tool} leaked {needle}: {text}");
        }
        let structured = serde_json::to_string(&response["result"]["structuredContent"]).unwrap();
        assert!(structured.contains("<HOME>"), "{structured}");
        assert!(structured.contains("<USER>"), "{structured}");
        assert!(structured.contains("<REDACTED>"), "{structured}");
    }
    let persisted = fs::read_to_string(roots.state_root.join("health.json")).unwrap();
    for needle in forbidden {
        assert!(
            !persisted.contains(needle),
            "persisted MCP-triggered health leaked {needle}: {persisted}"
        );
    }
}

#[test]
fn mcp_bad_config_fails_with_canonical_redacted_error() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root_guard = stage_test_support::short_temp_root().unwrap();
    let root = root_guard.path().to_path_buf();
    let bad = root.join("bad.toml");
    fs::write(&bad, "not = [valid toml").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_stage-mcp"))
        .args(["serve", "--stdio", "--config"])
        .arg(&bad)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "stderr={stderr}");
    assert!(stderr.contains("config.invalid_toml"), "stderr={stderr}");
    assert!(
        !stderr.contains(&bad.to_string_lossy().into_owned()),
        "raw config path leaked: {stderr}"
    );
    stage_testkit::cleanup_temp_root(&root);
}
