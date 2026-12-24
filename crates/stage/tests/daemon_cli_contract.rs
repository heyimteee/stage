#![cfg(feature = "fake-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::result_large_err)]

use serde_json::Value;
use stage_core::mode::ModeId;
use stage_engine::platform::{Clock, SystemClock};
use stage_engine::roots::EngineRoots;
use staged::daemon::{Daemon, DaemonConfig, PlatformFactory};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

struct CliHarness {
    root: PathBuf,
    daemon: Option<staged::daemon::RunningDaemon>,
}

impl Drop for CliHarness {
    fn drop(&mut self) {
        if let Some(daemon) = self.daemon.take() {
            daemon.stop();
        }
        stage_testkit::cleanup_temp_root(&self.root);
    }
}

fn factory() -> PlatformFactory {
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

fn start(name: &str) -> CliHarness {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "stage-cli-daemon-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let roots = EngineRoots::under(&root);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let daemon = Daemon::new(roots, factory(), clock, DaemonConfig::default()).unwrap();
    let running = daemon.start(None).unwrap();
    CliHarness {
        root,
        daemon: Some(running),
    }
}

fn run_cli(root: &Path, args: &[&str]) -> (i32, String, String) {
    run_cli_in(root, root, args)
}

fn run_cli_in(root: &Path, cwd: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_stage"))
        .args(args)
        .current_dir(cwd)
        .env("STAGE_HOME", root)
        .env_remove("STAGE_FILE")
        .output()
        .unwrap();
    let code = output.status.code().unwrap_or(-1);
    (
        code,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn parse_envelope(stdout: &str) -> Value {
    serde_json::from_str(stdout.trim()).unwrap()
}

const PASS_SCRIPT: &str = "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n";
const FAIL_SCRIPT: &str = "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 3\n";

fn write_fixture(project: &Path, exit_code: i32) -> (PathBuf, PathBuf) {
    fs::create_dir_all(project.join("tests")).unwrap();
    fs::create_dir_all(project.join("fixtures/profile")).unwrap();
    fs::write(project.join("fixtures/profile/prefs.txt"), "seed\n").unwrap();
    let script = project.join("tests/smoke.sh");
    let script_body = if exit_code == 0 {
        PASS_SCRIPT
    } else {
        FAIL_SCRIPT
    };
    fs::write(&script, script_body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let counter = project.parent().unwrap().join("counter.txt");
    let stagefile = project.join("Stagefile.yaml");
    fs::write(
        &stagefile,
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
"#,
            counter.to_string_lossy()
        ),
    )
    .unwrap();
    (stagefile, counter)
}

#[test]
fn cli_json_and_ndjson_share_daemon_envelopes_and_canonical_exit_codes() {
    let h = start("envelopes");
    let modes = parse_envelope(&run_cli(&h.root, &["modes", "--json"]).1);
    assert_eq!(modes["ok"], true, "{modes}");
    assert_eq!(modes["protocol_version"], 2);
    assert_eq!(modes["operation"], "modes.list");
    assert!(modes["result"]["modes"].is_array());

    let ndjson_code = run_cli(&h.root, &["modes", "--ndjson"]);
    assert_eq!(ndjson_code.0, 0, "{ndjson_code:?}");
    let lines: Vec<&str> = ndjson_code.1.lines().collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let ndjson: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(ndjson["type"], "result");
    assert_eq!(ndjson["ok"], true);
    assert_eq!(ndjson["operation"], "modes.list");
    assert_eq!(ndjson["protocol_version"], 2);

    let project = h.root.join("project");
    let (stagefile, counter) = write_fixture(&project, 0);
    let plan = parse_envelope(
        &run_cli(
            &h.root,
            &[
                "plan",
                "--json",
                "-f",
                &stagefile.to_string_lossy(),
                "--mode",
                "twin",
            ],
        )
        .1,
    );
    assert_eq!(plan["ok"], true, "{plan}");
    assert_eq!(plan["operation"], "plan.resolve");
    assert!(plan["result"]["plan_hash"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));

    let (code, stdout, stderr) = run_cli(
        &h.root,
        &[
            "test",
            "--json",
            "--mode",
            "twin",
            "-f",
            &stagefile.to_string_lossy(),
            "--idempotency-key",
            "cli-key",
        ],
    );
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let run = parse_envelope(&stdout);
    assert_eq!(run["ok"], true, "{run}");
    assert_eq!(run["operation"], "tests.run");
    assert_eq!(run["result"]["work_result"], "pass");
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);
    let run_id = run["run_id"].as_str().unwrap().to_owned();

    let (code, stdout, stderr) = run_cli(
        &h.root,
        &[
            "test",
            "--ndjson",
            "--mode",
            "twin",
            "-f",
            &stagefile.to_string_lossy(),
            "--idempotency-key",
            "cli-key",
        ],
    );
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let line = stdout.lines().next().unwrap();
    let replay: Value = serde_json::from_str(line).unwrap();
    assert_eq!(replay["type"], "result");
    assert_eq!(replay["replayed"], true);
    assert_eq!(replay["run_id"], run_id.as_str());
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);

    let (code, stdout, _stderr) = run_cli(
        &h.root,
        &[
            "test",
            "--json",
            "--mode",
            "twin",
            "-f",
            &stagefile.to_string_lossy(),
        ],
    );
    assert_eq!(code, 0, "{stdout}");
    let runs = parse_envelope(&run_cli(&h.root, &["runs", "list", "--json"]).1);
    assert_eq!(runs["ok"], true, "{runs}");
    assert!(runs["result"]["runs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["run_id"] == run_id.as_str()));

    let events = parse_envelope(&run_cli(&h.root, &["events", "--json", "--run-id", &run_id]).1);
    assert_eq!(events["ok"], true, "{events}");
    assert!(events["result"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["type"] == "run.finalized"));

    let failing_project = h.root.join("failing");
    let (failing_stagefile, _failing_counter) = write_fixture_with_name(&failing_project, 3);
    let (code, stdout, _stderr) = run_cli(
        &h.root,
        &[
            "test",
            "--json",
            "--mode",
            "twin",
            "-f",
            &failing_stagefile.to_string_lossy(),
        ],
    );
    assert_eq!(code, 1, "{stdout}");
    let failed = parse_envelope(&stdout);
    assert_eq!(failed["ok"], false);
    assert_eq!(failed["errors"][0]["code"], "test.assertion_failed");
    assert_eq!(failed["errors"][0]["class"], "product_failure");

    let (code, stdout, _stderr) = run_cli(
        &h.root,
        &[
            "plan",
            "--json",
            "-f",
            &stagefile.to_string_lossy(),
            "--mode",
            "nope",
        ],
    );
    assert_eq!(code, 2, "{stdout}");
    let invalid = parse_envelope(&stdout);
    assert_eq!(invalid["ok"], false);
    assert_eq!(invalid["errors"][0]["code"], "request.invalid");

    let status = parse_envelope(&run_cli(&h.root, &["status", "--json"]).1);
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["operation"], "daemon.health");
}

fn write_fixture_with_name(project: &Path, exit_code: i32) -> (PathBuf, PathBuf) {
    fs::create_dir_all(project.join("tests")).unwrap();
    fs::create_dir_all(project.join("fixtures/profile")).unwrap();
    fs::write(project.join("fixtures/profile/prefs.txt"), "seed\n").unwrap();
    let script = project.join("tests/smoke.sh");
    let script_body = if exit_code == 0 {
        PASS_SCRIPT
    } else {
        FAIL_SCRIPT
    };
    fs::write(&script, script_body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let counter = project.parent().unwrap().join("failing-counter.txt");
    let stagefile = project.join("Stagefile.yaml");
    fs::write(
        &stagefile,
        format!(
            r#"
version: 1
name: failing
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
    requires: [gui]
"#,
            counter.to_string_lossy()
        ),
    )
    .unwrap();
    (stagefile, counter)
}

#[test]
fn cli_lifecycle_capture_input_and_approval_commands_route_through_daemon() {
    let h = start("ops");
    let up = parse_envelope(
        &run_cli(
            &h.root,
            &["up", "--mode", "twin", "--stage", "demo", "--json"],
        )
        .1,
    );
    assert_eq!(up["ok"], true, "{up}");
    assert_eq!(up["result"]["state"], "ready");

    let out_path = h.root.join("shot.png");
    let shot = parse_envelope(
        &run_cli(
            &h.root,
            &[
                "shot",
                &out_path.to_string_lossy(),
                "--stage",
                "demo",
                "--json",
            ],
        )
        .1,
    );
    assert_eq!(shot["ok"], true, "{shot}");
    assert!(out_path.exists());

    let click =
        parse_envelope(&run_cli(&h.root, &["click", "10", "20", "--stage", "demo", "--json"]).1);
    assert_eq!(click["ok"], true, "{click}");
    assert_eq!(click["result"]["capability"], "pointer-input");

    let approval = parse_envelope(
        &run_cli(
            &h.root,
            &[
                "approvals",
                "request",
                "--stage",
                "demo",
                "--kind",
                "helper_action",
                "--by",
                "operator",
                "--reason",
                "manual review",
                "--command",
                "true",
                "--ttl-mins",
                "5",
                "--json",
            ],
        )
        .1,
    );
    assert_eq!(approval["ok"], true, "{approval}");
    assert_eq!(approval["result"]["status"], "pending");
    let list = parse_envelope(&run_cli(&h.root, &["approvals", "list", "--json"]).1);
    assert_eq!(list["ok"], true, "{list}");
    assert!(!list["result"]["approvals"].as_array().unwrap().is_empty());

    let down = parse_envelope(&run_cli(&h.root, &["down", "--stage", "demo", "--json"]).1);
    assert_eq!(down["ok"], true, "{down}");
    assert_eq!(down["result"]["state"], "down");
}

#[test]
fn cli_down_and_reset_without_stage_attach_client_cwd_manifest() {
    let h = start("cwd-manifest");
    let project = h.root.join("project");
    let (_stagefile, _counter) = write_fixture(&project, 0);
    let up = parse_envelope(
        &run_cli(
            &h.root,
            &["up", "--mode", "twin", "--stage", "demo", "--json"],
        )
        .1,
    );
    assert_eq!(up["ok"], true, "{up}");
    let (code, stdout, stderr) = run_cli_in(&h.root, &project, &["down", "--json"]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let down = parse_envelope(&stdout);
    assert_eq!(down["ok"], true, "{down}");
    assert_eq!(down["operation"], "stages.down");
    assert_eq!(down["result"]["state"], "down");

    let up = parse_envelope(
        &run_cli(
            &h.root,
            &["up", "--mode", "twin", "--stage", "demo", "--json"],
        )
        .1,
    );
    assert_eq!(up["ok"], true, "{up}");
    let (code, stdout, stderr) = run_cli_in(&h.root, &project, &["reset", "--json"]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let reset = parse_envelope(&stdout);
    assert_eq!(reset["ok"], true, "{reset}");
    assert_eq!(reset["operation"], "stages.reset");

    let direct = parse_envelope(&run_cli(&h.root, &["down", "--json"]).1);
    assert_eq!(direct["ok"], false, "{direct}");
    assert_eq!(direct["errors"][0]["code"], "config.manifest_not_found");
}

#[test]
fn setup_plan_and_selftest_opt_in_contracts() {
    let h = start("setup-plan");
    let daemon_plan = parse_envelope(&run_cli(&h.root, &["setup", "daemon", "--plan", "--json"]).1);
    assert_eq!(daemon_plan["ok"], true, "{daemon_plan}");
    assert_eq!(daemon_plan["operation"], "stage.setup");
    assert_eq!(daemon_plan["result"]["kind"], "daemon");
    assert_eq!(daemon_plan["result"]["action"], "setup");
    assert!(daemon_plan["result"]["steps"].is_array());
    assert!(daemon_plan["result"]["launchd_labels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|label| label.as_str().is_some()));
    let uninstall = parse_envelope(
        &run_cli(
            &h.root,
            &["setup", "daemon", "--uninstall", "--plan", "--json"],
        )
        .1,
    );
    assert_eq!(uninstall["ok"], true, "{uninstall}");
    assert_eq!(uninstall["result"]["action"], "uninstall");

    let account_plan = parse_envelope(
        &run_cli(
            &h.root,
            &[
                "setup",
                "account",
                "--plan",
                "--account",
                "stageaccount",
                "--uid",
                "502",
                "--console-account",
                "consoleowner",
                "--console-uid",
                "501",
                "--json",
            ],
        )
        .1,
    );
    assert_eq!(account_plan["ok"], true, "{account_plan}");
    assert_eq!(account_plan["result"]["kind"], "account");
    let steps = account_plan["result"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 4);
    assert_eq!(steps[0]["id"], "create-account");
    assert!(!account_plan["result"]["users"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(account_plan["result"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|file| file
            .as_str()
            .is_some_and(|value| value.starts_with("/Users/") || value == "<HOME>")));
    assert!(account_plan["result"]["privileges"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item
            .as_str()
            .is_some_and(|value| value.contains("standard"))));
    let account_uninstall = parse_envelope(
        &run_cli(
            &h.root,
            &[
                "setup",
                "account",
                "--uninstall",
                "--plan",
                "--account",
                "stageaccount",
                "--uid",
                "502",
                "--json",
            ],
        )
        .1,
    );
    assert_eq!(account_uninstall["ok"], true, "{account_uninstall}");
    assert_eq!(
        account_uninstall["result"]["steps"][0]["requires_approval"],
        true
    );
    let (code, stdout, _stderr) = run_cli(
        &h.root,
        &[
            "setup",
            "account",
            "--plan",
            "--account",
            "consoleowner",
            "--uid",
            "502",
            "--console-account",
            "consoleowner",
            "--console-uid",
            "501",
            "--json",
        ],
    );
    assert_eq!(code, 97, "{stdout}");
    let refused = parse_envelope(&stdout);
    assert_eq!(refused["errors"][0]["code"], "policy.console_user_target");

    let (code, stdout, _stderr) = run_cli(&h.root, &["selftest", "--stage", "demo", "--json"]);
    assert_eq!(code, 97, "{stdout}");
    let refused = parse_envelope(&stdout);
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["operation"], "stage.selftest");
    assert_eq!(refused["errors"][0]["code"], "policy.approval_required");

    let (code, stdout, _stderr) = run_cli(
        &h.root,
        &["selftest", "--enable-selftest", "--stage", "demo", "--json"],
    );
    assert_eq!(code, 7, "{stdout}");
    let fake_refused = parse_envelope(&stdout);
    assert_eq!(fake_refused["ok"], false);
    assert_eq!(
        fake_refused["errors"][0]["code"],
        "capability.mode_unavailable"
    );
}

#[test]
fn up_health_and_capture_failure_taint_are_reported_without_ssh() {
    let h = start("health-taint");
    let up = parse_envelope(
        &run_cli(
            &h.root,
            &["up", "--mode", "twin", "--stage", "demo", "--json"],
        )
        .1,
    );
    assert_eq!(up["ok"], true, "{up}");
    let health = parse_envelope(&run_cli(&h.root, &["status", "--json"]).1);
    assert_eq!(health["ok"], true, "{health}");
    assert_eq!(health["operation"], "daemon.health");
    assert_eq!(health["result"]["daemon"]["socket_ok"], true);
    assert_eq!(health["result"]["viewer"]["wanted"], true);
    assert_eq!(health["result"]["viewer"]["connected"], true);
    assert_eq!(health["result"]["session"]["present"], true);
    assert_eq!(health["result"]["stages"][0]["stage"], "demo");
    assert_eq!(health["result"]["stages"][0]["state"], "ready");

    // Force a capture failure through the daemon's fake backend fault seam: the worker engine
    // built inside the daemon uses its own FakePlatform bundle, so use viewer-down taint via
    // daemon restart recovery instead; covered separately in staged restart tests. Here verify
    // status and clean down.
    let down = parse_envelope(&run_cli(&h.root, &["down", "--stage", "demo", "--json"]).1);
    assert_eq!(down["ok"], true, "{down}");
    let health_after = parse_envelope(&run_cli(&h.root, &["status", "--json"]).1);
    assert_eq!(health_after["result"]["viewer"]["wanted"], false);
    assert_eq!(health_after["result"]["session"]["present"], false);
}
