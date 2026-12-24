#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "fake-backend")]

use serde_json::Value;
use stage_core::evidence_v2::{verify_bundle, RunResult};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_stage")
}

struct Env {
    root: PathBuf,
    project: PathBuf,
    xdg: PathBuf,
    secret_env: String,
    secret_value: String,
}

impl Drop for Env {
    fn drop(&mut self) {
        if self.root.exists() {
            stage_core::error::best_effort(fs::remove_dir_all(&self.root), "test_command.env");
        }
    }
}

impl Env {
    fn new(name: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "stage-cli-test-{name}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let project = root.join("project");
        let xdg = root.join("xdg");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(xdg.join("home")).unwrap();
        fs::create_dir_all(root.join("config")).unwrap();
        fs::write(
            root.join("config/stage.toml"),
            format!(
                "[mac]\nssh_host = \"lab-host\"\nvnc_host = \"192.0.2.10\"\nvnc_port = 5900\nconsole_user = \"console-user\"\nlab_dir = \"dev/stage-lab\"\n[stage]\nname = \"demo\"\naccount = \"stage-user\"\nuid = 502\nsecret_file = \"~/.secret\"\nshared = \"/Users/Shared/demo-lab\"\nevidence = \"{}\"\n[shadow]\nenabled = false\n",
                xdg.join("data/stage/evidence").display()
            ),
        )
        .unwrap();
        fs::create_dir_all(project.join("tests")).unwrap();
        fs::create_dir_all(project.join("fixtures/profile")).unwrap();
        fs::write(project.join("fixtures/profile/prefs.txt"), "seed\n").unwrap();
        Self {
            root,
            project,
            xdg,
            secret_env: format!("STAGE_CLI_SECRET_{}_{}", std::process::id(), seq),
            secret_value: String::from("sk-cli-canary-0123456789abcdef"),
        }
    }

    fn write_script(&self, relative: &str, body: &str) {
        let path = self.project.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, body).unwrap();
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&path, permissions).unwrap();
    }

    fn write_stagefile(&self, yaml: &str) {
        let text = yaml.replace("__SECRET_ENV__", &self.secret_env);
        fs::write(self.project.join("Stagefile.yaml"), text).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(binary());
        command
            .args(args)
            .current_dir(&self.project)
            .env("HOME", self.xdg.join("home"))
            .env("USER", "cli-user")
            .env("XDG_CONFIG_HOME", self.xdg.join("config"))
            .env("XDG_STATE_HOME", self.xdg.join("state"))
            .env("XDG_DATA_HOME", self.xdg.join("data"))
            .env("XDG_CACHE_HOME", self.xdg.join("cache"))
            .env("XDG_RUNTIME_DIR", self.xdg.join("runtime"))
            .env("STAGE_CONFIG", self.root.join("config/stage.toml"))
            .env(&self.secret_env, &self.secret_value)
            .env_remove("STAGE_FILE")
            .env_remove("STAGE_MODE")
            .env_remove("STAGE_MODES")
            .env_remove("STAGE_PROFILE")
            .env_remove("STAGE_HOME");
        command
    }

    fn run(&self, args: &[&str]) -> (i32, Value, String, String) {
        let output = self.command(args).output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let value: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
            panic!("stdout not JSON ({error}): {stdout}\nstderr: {stderr}")
        });
        (output.status.code().unwrap_or(-1), value, stdout, stderr)
    }

    fn evidence_root(&self) -> PathBuf {
        self.xdg.join("data/stage/evidence")
    }
}

fn all_text_under(dir: &Path) -> String {
    let mut out = String::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                out.push_str(&all_text_under(&path));
            } else if let Ok(bytes) = fs::read(&path) {
                out.push_str(&String::from_utf8_lossy(&bytes));
                out.push('\n');
            }
        }
    }
    out
}

fn success_yaml() -> &'static str {
    r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
environment:
  locale: en_US.UTF-8
  timezone: UTC
  fixture_home: ./fixtures/profile
secrets:
  API_TOKEN:
    from: host-env
    name: __SECRET_ENV__
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
    requires: [gui, clipboard]
    artifacts:
      - path: reports/
        required: true
    on_success: [screenshot]
"#
}

fn write_success_scripts(env: &Env) {
    env.write_script(
        "tests/smoke.sh",
        "#!/bin/sh\nset -eu\ntest -z \"${STAGE_MODE:-}\"\ntest -z \"${STAGE_SHADOW:-}\"\ntest -f \"$HOME/prefs.txt\"\nmkdir -p \"$STAGE_WORKSPACE/reports\"\necho \"token=$API_TOKEN\" > \"$STAGE_WORKSPACE/reports/out.txt\"\necho \"log token=$API_TOKEN home=$HOME\"\nexit 0\n",
    );
}

#[test]
fn stage_test_mode_twin_json_runs_managed_lifecycle_seals_evidence_and_redacts() {
    let env = Env::new("success");
    env.write_stagefile(success_yaml());
    write_success_scripts(&env);
    let (code, value, stdout, stderr) =
        env.run(&["test", "--mode", "twin", "--backend", "fake", "--json"]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["ok"], true);
    assert_eq!(value["operation"], "stage.test");
    assert_eq!(value["mode"], "twin");
    let run_id = value["run_id"].as_str().unwrap();
    assert!(run_id.starts_with("run-"));
    assert_eq!(run_id.len(), "run-20261220T153000Z-a1b2c3d4".len());
    assert_eq!(value["result"]["work_result"], "pass");
    assert_eq!(value["result"]["result"], "pass");
    assert_eq!(value["result"]["rc"], 0);
    assert_eq!(value["result"]["tests"][0]["name"], "smoke");
    assert_eq!(value["result"]["tests"][0]["status"], "pass");
    assert_eq!(value["cleanup"]["status"], "clean");
    assert_eq!(value["cleanup"]["verified"], true);
    assert_eq!(value["partial_state"]["present"], false);
    assert_eq!(value["evidence"]["bundle_id"], run_id);
    assert!(
        value["errors"].is_null()
            || value["errors"]
                .as_array()
                .map(|a| a.is_empty())
                .unwrap_or(true)
    );
    let evidence_root = env.evidence_root();
    let bundle_path = evidence_root.join("runs/twin").join(run_id);
    assert!(bundle_path.is_dir());
    let verified = verify_bundle(&bundle_path).unwrap();
    assert_eq!(verified.result, RunResult::Pass);
    assert_eq!(verified.verdict.summary.passed, 1);
    assert!(bundle_path.join("run.json").is_file());
    assert!(bundle_path.join("verdict.json").is_file());
    assert!(bundle_path.join("provenance.json").is_file());
    assert!(bundle_path.join("fingerprint.json").is_file());
    assert!(bundle_path.join("events.ndjson").is_file());
    assert!(bundle_path.join("cleanup.json").is_file());
    assert!(bundle_path.join("integrity.json").is_file());
    let provenance: Value =
        serde_json::from_str(&fs::read_to_string(bundle_path.join("provenance.json")).unwrap())
            .unwrap();
    assert_eq!(provenance["backend"]["kind"], "fake");
    let fingerprint: Value =
        serde_json::from_str(&fs::read_to_string(bundle_path.join("fingerprint.json")).unwrap())
            .unwrap();
    assert_eq!(fingerprint["extensions"]["backend"]["kind"], "fake");
    assert_eq!(fingerprint["extensions"]["os"]["state"], "unprobed");
    assert_eq!(fingerprint["extensions"]["host_key"]["state"], "unprobed");
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(bundle_path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    assert!(manifest["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|artifact| artifact["source_path"] == "reports/out.txt"));
    let capture: Value =
        serde_json::from_str(&fs::read_to_string(bundle_path.join("capture.json")).unwrap())
            .unwrap();
    assert!(capture["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|decision| decision["selector"] == "screenshot" && decision["status"] == "captured"));
    let evidence_text = all_text_under(&evidence_root);
    assert!(!evidence_text.contains(&env.secret_value));
    assert!(!evidence_text.contains(&env.root.to_string_lossy().into_owned()));
    assert!(evidence_text.contains("<REDACTED>"));
    assert!(!stdout.contains(&env.secret_value));
    assert!(!stderr.contains(&env.secret_value));
    assert!(!stdout.contains(&env.root.to_string_lossy().into_owned()));
    assert!(!evidence_root.join("host.lease.json").exists());
    assert!(!evidence_root.join("pending-cleanup").exists());
    assert!(!env.xdg.join("state/stage/runs").join(run_id).exists());
    assert!(evidence_root
        .join("staging")
        .read_dir()
        .map(|mut entries| entries.next().is_none())
        .unwrap_or(true));

    let (code2, value2, stdout2, stderr2) =
        env.run(&["test", "--mode", "twin", "--backend", "fake", "--json"]);
    assert_eq!(code2, 0, "stdout={stdout2} stderr={stderr2}");
    assert_ne!(value2["run_id"], value["run_id"]);
    assert!(value2["ok"].as_bool().unwrap());
    let listed: Vec<String> = fs::read_dir(evidence_root.join("runs/twin"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(listed.len(), 2);

    let (code3, value3, stdout3, stderr3) = env.run(&[
        "test",
        "--mode",
        "twin",
        "--backend",
        "fake",
        "--idempotency-key",
        "cli-key",
        "--json",
    ]);
    assert_eq!(code3, 0, "stdout={stdout3} stderr={stderr3}");
    let (code4, value4, stdout4, stderr4) = env.run(&[
        "test",
        "--mode",
        "twin",
        "--backend",
        "fake",
        "--idempotency-key",
        "cli-key",
        "--json",
    ]);
    assert_eq!(code4, 0, "stdout={stdout4} stderr={stderr4}");
    assert_eq!(value4["run_id"], value3["run_id"]);
    assert_eq!(
        value4["evidence"]["bundle_id"],
        value3["evidence"]["bundle_id"]
    );
    let listed_after: Vec<String> = fs::read_dir(evidence_root.join("runs/twin"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(listed_after.len(), 3);
    stage_testkit::cleanup_temp_root(&env.root);
}

#[test]
fn stage_test_product_failure_timeout_capability_refusal_and_cancel_map_to_contract_exits() {
    let env = Env::new("failures");
    env.write_stagefile(success_yaml());
    env.write_script(
        "tests/smoke.sh",
        "#!/bin/sh\nset -eu\nmkdir -p \"$STAGE_WORKSPACE/reports\"\necho failed > \"$STAGE_WORKSPACE/reports/out.txt\"\nexit 1\n",
    );
    let (code, value, stdout, stderr) =
        env.run(&["test", "--mode", "twin", "--backend", "fake", "--json"]);
    assert_eq!(code, 1, "stdout={stdout} stderr={stderr}");
    assert_eq!(value["ok"], false);
    assert_eq!(value["error_code"], "error");
    assert_eq!(value["errors"][0]["code"], "test.assertion_failed");
    assert_eq!(value["errors"][0]["class"], "product_failure");
    assert_eq!(value["result"]["work_result"], "fail");
    assert_eq!(value["result"]["rc"], 1);
    assert_eq!(value["cleanup"]["status"], "clean");
    let bundle_path = env
        .evidence_root()
        .join("runs/twin")
        .join(value["run_id"].as_str().unwrap());
    assert_eq!(verify_bundle(&bundle_path).unwrap().result, RunResult::Fail);
    stage_testkit::cleanup_temp_root(&env.root);

    let env = Env::new("timeout");
    env.write_stagefile(
        r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: hangs
    run: ./tests/hang.sh
    timeout: 1s
"#,
    );
    env.write_script("tests/hang.sh", "#!/bin/sh\nsleep 30\n");
    let started = std::time::Instant::now();
    let (code, value, stdout, stderr) =
        env.run(&["test", "--mode", "twin", "--backend", "fake", "--json"]);
    assert!(started.elapsed() < std::time::Duration::from_secs(8));
    assert_eq!(code, 98, "stdout={stdout} stderr={stderr}");
    assert_eq!(value["ok"], false);
    assert_eq!(value["errors"][0]["code"], "timeout.test");
    assert_eq!(value["errors"][0]["class"], "timeout");
    assert_eq!(value["result"]["work_result"], "fail");
    assert_eq!(value["result"]["rc"], 98);
    assert_eq!(value["result"]["tests"][0]["status"], "timeout");
    assert_eq!(value["cleanup"]["status"], "clean");
    let bundle_path = env
        .evidence_root()
        .join("runs/twin")
        .join(value["run_id"].as_str().unwrap());
    assert_eq!(verify_bundle(&bundle_path).unwrap().result, RunResult::Fail);
    stage_testkit::cleanup_temp_root(&env.root);

    let env = Env::new("capability");
    env.write_stagefile(
        r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: panel
    run: ./tests/panel.sh
    timeout: 10s
    requires:
      - capability: physical-panel
        fidelity: native
"#,
    );
    env.write_script("tests/panel.sh", "#!/bin/sh\nexit 0\n");
    let (code, value, stdout, stderr) =
        env.run(&["test", "--mode", "twin", "--backend", "fake", "--json"]);
    assert_eq!(code, 7, "stdout={stdout} stderr={stderr}");
    assert_eq!(value["ok"], false);
    assert!(value["errors"]
        .as_array()
        .unwrap()
        .iter()
        .all(|error| error["code"] == "capability.missing"));
    assert_eq!(value["cleanup"]["status"], "not_required");
    assert!(!env.evidence_root().join("runs").exists());
    assert!(!env.evidence_root().join("host.lease.json").exists());
    assert!(!env.evidence_root().join("staging").exists());
    assert!(!env.xdg.join("runtime/stage/locks").exists());
    stage_testkit::cleanup_temp_root(&env.root);

    let env = Env::new("cancel");
    let pid_file = env.root.join("child.pid");
    env.write_stagefile(&format!(
        r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
environment:
  env:
    PID_FILE: {}
hooks:
  teardown:
    - name: after-cancel
      run: ./scripts/teardown.sh
      timeout: 10s
tests:
  - name: long
    run: ./tests/long.sh
    timeout: 30s
"#,
        pid_file.to_string_lossy()
    ));
    env.write_script(
        "tests/long.sh",
        "#!/bin/sh\nset -eu\nsleep 30 &\necho $! > \"$PID_FILE\"\nprintf 'ready\\n' > \"$PID_FILE.ready\"\nwait\n",
    );
    env.write_script(
        "scripts/teardown.sh",
        "#!/bin/sh\necho teardown-ran\nexit 0\n",
    );
    let child = env
        .command(&["test", "--mode", "twin", "--backend", "fake", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = pid_file.with_extension("pid.ready");
    {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "test process did not signal ready"
            );
            std::thread::yield_now();
        }
    }
    let status = Command::new("kill")
        .arg("-INT")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let value: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("not json ({error}): {stdout}\n{stderr}"));
    assert_eq!(
        output.status.code(),
        Some(9),
        "stdout={stdout} stderr={stderr}"
    );
    assert_eq!(value["ok"], false);
    assert_eq!(value["errors"][0]["code"], "cancel.requested");
    assert_eq!(value["result"]["work_result"], "cancelled");
    assert_eq!(value["result"]["rc"], 9);
    assert_eq!(value["result"]["tests"][0]["status"], "interrupted");
    assert_eq!(value["cleanup"]["status"], "clean");
    let bundle_path = env
        .evidence_root()
        .join("runs/twin")
        .join(value["run_id"].as_str().unwrap());
    let verified = verify_bundle(&bundle_path).unwrap();
    assert_eq!(verified.result, RunResult::Cancelled);
    let logs = all_text_under(&bundle_path.join("logs"));
    assert!(logs.contains("teardown-ran"));
    if let Ok(text) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = text.trim().parse::<u32>() {
            use stage_engine::platform::{ProcessProbe, SystemProcessProbe};
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while SystemProcessProbe.alive(pid) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "cancelled child process survived"
                );
                std::thread::yield_now();
            }
        }
    }
    assert!(!env.evidence_root().join("host.lease.json").exists());
    stage_testkit::cleanup_temp_root(&env.root);
}

#[test]
fn stage_test_fake_backend_rejects_non_twin_mode_explicitly() {
    let env = Env::new("fake-shadow");
    env.write_stagefile(
        r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: twin
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
"#,
    );
    env.write_script("tests/smoke.sh", "#!/bin/sh\nexit 0\n");
    let (code, value, stdout, stderr) =
        env.run(&["test", "--mode", "shadow", "--backend", "fake", "--json"]);
    assert_eq!(code, 7, "stdout={stdout} stderr={stderr}");
    assert_eq!(value["ok"], false);
    assert_eq!(value["errors"][0]["code"], "capability.mode_unavailable");
    assert_eq!(value["cleanup"]["status"], "not_required");
    assert!(!env.evidence_root().join("runs").exists());
    assert!(!env.evidence_root().join("host.lease.json").exists());
    assert!(!env.evidence_root().join("staging").exists());
    stage_testkit::cleanup_temp_root(&env.root);
}
