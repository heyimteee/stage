#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        clippy::panic,
        reason = "integration test helpers unwrap fixture setup and panic on invariant failures"
    )
)]

use serde_json::Value;
use stage_core::evidence_v2::{verify_bundle, RunResult, TestStatus};
use stage_core::mode::ModeId;
use stage_core::redact::Redactor;
use stage_core::stagefile::{LoadedStagefile, PlanOptions};
use stage_engine::engine::{cleanup_step_names, Engine, TestRunRequest};
use stage_engine::journal::Journal;
use stage_engine::roots::EngineRoots;
use stage_testkit::FakePlatform;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

fn create_private_dir_all(path: impl AsRef<Path>) {
    let path = path.as_ref();
    let mut missing = Vec::new();
    let mut current = path;
    while !current.exists() {
        missing.push(current.to_path_buf());
        let Some(parent) = current.parent() else {
            break;
        };
        current = parent;
    }
    for dir in missing.into_iter().rev() {
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn redactor_fixture() -> stage_core::redact::Redactor {
    stage_core::redact::Redactor::for_single_user("stage-test", "/tmp/stage-test-home").unwrap()
}

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
}

fn write_script(root: &Path, relative: &str, body: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        create_private_dir_all(parent);
    }
    fs::write(&path, body).unwrap();
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&path, permissions).unwrap();
}

fn load_project(root: &Path, yaml: &str) -> LoadedStagefile {
    fs::write(root.join("Stagefile.yaml"), yaml).unwrap();
    let discovered = stage_project::discover(Some(&root.join("Stagefile.yaml")), root).unwrap();
    stage_project::load_discovered(discovered).unwrap()
}

fn plan_for(loaded: &LoadedStagefile, mode: ModeId) -> stage_core::stagefile::Plan {
    let outcome = stage_project::build_plan(
        loaded,
        &PlanOptions {
            modes: Some(vec![mode]),
            ..PlanOptions::default()
        },
    )
    .unwrap();
    assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
    outcome.plan
}

fn request(
    run_id: &str,
    loaded: &LoadedStagefile,
    plan: stage_core::stagefile::Plan,
    mode: ModeId,
) -> TestRunRequest {
    TestRunRequest {
        run_id: run_id.to_owned(),
        stage: loaded.manifest.name.clone(),
        mode,
        owner: String::from("test-owner"),
        correlation_id: Some(String::from("corr-test")),
        idempotency_scope: None,
        loaded: loaded.clone(),
        plan,
        profile: String::from("default"),
        selection: Vec::new(),
        lockfile_sha256: None,
        lease_ttl_secs: 120,
        cancel: None,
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

fn copy_fixtures(root: &Path) {
    create_private_dir_all(root.join("fixtures/profile"));
    fs::write(root.join("fixtures/profile/prefs.txt"), "seed\n").unwrap();
    create_private_dir_all(root.join("tests"));
    create_private_dir_all(root.join("scripts"));
}

#[test]
fn managed_twin_run_prepares_env_runs_hooks_tests_collects_artifacts_and_seals_clean_evidence() {
    let root = temp_root("success");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let secret_env = format!("STAGE_TEST_SECRET_{}", std::process::id());
    let secret_value = String::from("sk-canary-secret-value-0123456789");
    std::env::set_var(&secret_env, &secret_value);
    let yaml = r#"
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
secrets:
  API_TOKEN:
    from: host-env
    name: __SECRET_ENV__
workspace:
  source: .
  exclude: [.git, excluded.txt]
hooks:
  setup:
    - name: prepare-reports
      run: ./scripts/setup.sh
      timeout: 10s
  teardown:
    - name: cleanup-reports
      run: ./scripts/teardown.sh
      timeout: 10s
tests:
  - name: first
    run: ./tests/first.sh
    timeout: 10s
    requires: [gui, clipboard]
    artifacts:
      - path: reports/
        required: true
    on_success: [screenshot]
  - name: second
    run: ./tests/second.sh
    timeout: 10s
    depends_on: [first]
    artifacts:
      - path: reports/second.txt
        required: true
"#
    .replace("__SECRET_ENV__", &secret_env);
    let loaded = load_project(&project, yaml.as_ref());
    fs::write(project.join("excluded.txt"), "excluded\n").unwrap();
    create_private_dir_all(project.join(".git"));
    fs::write(project.join(".git/config"), "ignored\n").unwrap();
    write_script(
        &project,
        "scripts/setup.sh",
        "#!/bin/sh\nset -eu\ntest -z \"${STAGE_MODE:-}\"\ntest -z \"${STAGE_SHADOW:-}\"\ntest -d \"$STAGE_WORKSPACE\"\ntest -f \"$HOME/prefs.txt\"\ntest ! -e \"$STAGE_WORKSPACE/.git\"\ntest ! -e \"$STAGE_WORKSPACE/excluded.txt\"\nmkdir -p \"$STAGE_WORKSPACE/reports\"\nprintf '%s\\n' \"agent=$API_TOKEN\" > \"$STAGE_ARTIFACTS/env.txt\"\nprintf 'setup\\n' > \"$STAGE_WORKSPACE/reports/order.txt\"\nprintf 'setup artifact\\n' > \"$STAGE_WORKSPACE/reports/setup.txt\"\n",
    );
    write_script(
        &project,
        "scripts/teardown.sh",
        "#!/bin/sh\nset -eu\ntest -f \"$HOME/prefs.txt\"\nprintf 'teardown\\n' >> \"$STAGE_WORKSPACE/reports/order.txt\"\n",
    );
    write_script(
        &project,
        "tests/first.sh",
        "#!/bin/sh\nset -eu\ntest \"$STAGE_TEST_NAME\" = first\ncase \"$STAGE_RUN_ID\" in run-*-*) ;; *) exit 9;; esac\ntest -n \"$STAGE_DRIVER\"\ntest -n \"$STAGE_DRIVER_TOKEN_FILE\"\ntest ! -e \"$STAGE_DRIVER_TOKEN_FILE\"\ntest \"$LANG\" = en_US.UTF-8\ntest \"$TZ\" = UTC\necho \"first token=$API_TOKEN home=$HOME\"\nprintf 'first\\n' >> \"$STAGE_WORKSPACE/reports/order.txt\"\nprintf 'first output\\n' > \"$STAGE_WORKSPACE/reports/first.txt\"\n",
    );
    write_script(
        &project,
        "tests/second.sh",
        "#!/bin/sh\nset -eu\ntest \"$STAGE_TEST_NAME\" = second\ngrep -q '^first$' \"$STAGE_WORKSPACE/reports/order.txt\"\nprintf 'second output\\n' > \"$STAGE_WORKSPACE/reports/second.txt\"\n",
    );
    let run_id = stage_core::evidence_v2::format_run_id(1_790_000_000, "a1b2c3d4");
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_000_000);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let outcome = engine
        .run_test(&request(&run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    std::env::remove_var(&secret_env);
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    assert_eq!(outcome.envelope.exit_code(), 0);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    outcome.envelope.check_invariants().unwrap();
    assert_eq!(outcome.result, RunResult::Pass);
    assert_eq!(
        outcome.envelope.evidence.bundle_id.as_deref(),
        Some(run_id.as_str())
    );
    assert_eq!(outcome.cleanup.status.as_str(), "clean");
    assert!(outcome.cleanup.verified);
    assert!(!outcome.partial_state.present);
    assert_eq!(outcome.envelope.run_id, run_id);
    assert_eq!(outcome.envelope.mode.as_deref(), Some("twin"));
    assert_eq!(outcome.verdict.summary.total, 2);
    assert_eq!(outcome.verdict.summary.passed, 2);
    assert_eq!(outcome.verdict.tests[0].name, "first");
    assert_eq!(outcome.verdict.tests[1].name, "second");
    let bundle_path = outcome.bundle_path.clone().unwrap();
    assert_eq!(
        bundle_path,
        roots.evidence_root.join("runs/twin").join(&run_id)
    );
    let verified = verify_bundle(&bundle_path).unwrap();
    assert_eq!(verified.result, RunResult::Pass);
    assert_eq!(verified.verdict.cleanup.status.as_str(), "clean");
    assert_eq!(verified.verdict.mode_metadata.mode, ModeId::Twin);
    assert!(bundle_path.join("provenance.json").is_file());
    assert!(bundle_path.join("fingerprint.json").is_file());
    assert!(bundle_path.join("events.ndjson").is_file());
    assert!(bundle_path.join("cleanup.json").is_file());
    assert!(bundle_path.join("integrity.json").is_file());
    let cleanup_json: Value =
        serde_json::from_str(&fs::read_to_string(bundle_path.join("cleanup.json")).unwrap())
            .unwrap();
    let steps: Vec<&str> = cleanup_json["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["step"].as_str().unwrap())
        .collect();
    let expected_order = vec![
        "stop_jobs",
        "stop_viewer",
        "restore_labels",
        "logout",
        "stop_watchdogs",
        "archive_artifacts",
        "verify_residual",
        "release_locks",
        "finalize_evidence",
    ];
    assert_eq!(cleanup_step_names(), expected_order);
    let actual_order: Vec<&str> = steps
        .iter()
        .copied()
        .filter(|step| !step.starts_with("teardown:"))
        .collect();
    assert_eq!(actual_order, expected_order);

    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(bundle_path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    let artifacts = manifest["artifacts"].as_array().unwrap();
    let sources: Vec<&str> = artifacts
        .iter()
        .filter_map(|artifact| artifact["source_path"].as_str())
        .collect();
    assert!(sources.contains(&"reports/first.txt"), "{sources:?}");
    assert!(sources.contains(&"reports/second.txt"), "{sources:?}");
    assert!(sources.contains(&"reports/order.txt"), "{sources:?}");
    assert!(sources.contains(&"reports/setup.txt"), "{sources:?}");
    assert!(!sources.contains(&"excluded.txt"));
    let capture: Value =
        serde_json::from_str(&fs::read_to_string(bundle_path.join("capture.json")).unwrap())
            .unwrap();
    let decisions = capture["decisions"].as_array().unwrap();
    assert!(decisions
        .iter()
        .any(|decision| decision["selector"] == "screenshot" && decision["status"] == "captured"));
    let artifacts_text = all_text_under(&bundle_path);
    assert!(!artifacts_text.contains(&secret_value));
    assert!(!artifacts_text.contains(&root.to_string_lossy().into_owned()));
    assert!(artifacts_text.contains("<REDACTED>"));
    assert!(!artifacts_text.contains("STAGE_MODE"));
    let snapshot = platform.snapshot();
    assert!(snapshot.account_verified);
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    assert!(snapshot.baseline_snapshotted);
    assert!(snapshot.baseline_restored);
    assert_eq!(snapshot.capture_count, 1);
    assert_eq!(snapshot.session_login_count, 1);
    assert!(snapshot.helper_invocations.len() >= 3);
    assert!(!roots.host_lease_path().exists());
    assert!(
        stage_engine::locks::StageLock::new(&roots.runtime_root, "demo")
            .unwrap()
            .holder()
            .unwrap()
            .is_none()
    );
    assert!(
        stage_engine::locks::StageLock::workspace(&roots.runtime_root, "demo")
            .unwrap()
            .holder()
            .unwrap()
            .is_none()
    );
    assert!(!roots.run_root(&run_id).unwrap().exists());
    assert!(!roots.pending_cleanup_path(&run_id).unwrap().exists());
    assert!(!roots.evidence_root.join("staging").join(&run_id).exists());

    let journal = Journal::new(roots.journal_path());
    let entries = journal.read_all().unwrap();
    let transitions: Vec<(String, String)> = entries
        .iter()
        .filter_map(|entry| match &entry.event {
            stage_engine::journal::JournalEvent::Transition { from, to, .. } => {
                Some((from.to_string(), to.to_string()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        transitions,
        vec![
            (String::from("idle"), String::from("starting")),
            (String::from("starting"), String::from("up")),
            (String::from("up"), String::from("ready")),
            (String::from("ready"), String::from("running")),
            (String::from("running"), String::from("ready")),
            (String::from("ready"), String::from("stopping")),
            (String::from("stopping"), String::from("down")),
        ]
    );
    assert!(journal.pending_operations().unwrap().is_empty());
    let events = fs::read_to_string(bundle_path.join("events.ndjson")).unwrap();
    let event_types: Vec<String> = events
        .lines()
        .map(|line| {
            serde_json::from_str::<Value>(line).unwrap()["type"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert!(event_types.contains(&String::from("run.started")));
    assert!(event_types.contains(&String::from("test.started")));
    assert!(event_types.contains(&String::from("test.finished")));
    assert!(event_types.contains(&String::from("artifact.captured")));
    assert!(event_types.contains(&String::from("run.finalized")));
    assert_eq!(platform.clock().now_unix(), 1_790_000_000);
    stage_testkit::cleanup_temp_root(&root);
}

fn project_with(
    name: &str,
    yaml: &str,
    scripts: &[(&str, &str)],
) -> (stage_test_support::ShortTempRoot, PathBuf, LoadedStagefile) {
    let root = temp_root(name);
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let loaded = load_project(&project, yaml);
    for (relative, body) in scripts {
        write_script(&project, relative, body);
    }
    (root, project, loaded)
}

fn simple_yaml(extra: &str) -> String {
    format!(
        "version: 1\nname: demo\nmodes:\n  allowed: [twin]\n  default: twin\nenvironment:\n  fixture_home: ./fixtures/profile\n{extra}tests:\n  - name: smoke\n    run: ./tests/smoke.sh\n    timeout: 30s\n"
    )
}

const SMOKE_PASS: &str = "#!/bin/sh\nset -eu\nexit 0\n";

#[test]
fn idempotency_replay_returns_recorded_result_without_duplicate_execution_and_rejects_conflict() {
    let root = temp_root("idempotency");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let counter = root.join("counter.txt");
    let yaml = simple_yaml(&format!(
        "  env:\n    COUNTER_FILE: {}\n",
        counter.to_string_lossy()
    ));
    let loaded = load_project(&project, yaml.as_ref());
    write_script(
        &project,
        "tests/smoke.sh",
        "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_000_100);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run1 = "run-20261220T153100Z-a1b2c3d4";
    let run2 = "run-20261220T153101Z-b1b2c3d4";
    let mut req1 = request(run1, &loaded, plan.clone(), ModeId::Twin);
    req1.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "key-1",
    ));
    let first = engine.run_test(&req1).unwrap();
    assert!(first.envelope.ok);
    let lines_after_first = fs::read_to_string(&counter).unwrap().lines().count();
    assert_eq!(lines_after_first, 1);
    let mut req2 = request(run2, &loaded, plan.clone(), ModeId::Twin);
    req2.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "key-1",
    ));
    let replay = engine.run_test(&req2).unwrap();
    assert_eq!(replay, first);
    assert_eq!(replay.run_id, run1);
    assert_eq!(
        fs::read_to_string(&counter).unwrap().lines().count(),
        1,
        "idempotency replay must not execute the test again"
    );
    assert_eq!(
        stage_core::evidence_v2::list_bundles(&roots.evidence_root)
            .unwrap()
            .len(),
        1
    );

    let mut conflicting = request(run2, &loaded, plan, ModeId::Twin);
    conflicting.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "key-1",
    ));
    conflicting.stage = String::from("other-stage");
    let error = engine.run_test(&conflicting).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::DaemonIdempotencyConflict
    );
    assert_eq!(error.code.exit(), 2);
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn invalid_transitions_and_lease_or_lock_conflicts_fail_before_side_effects() {
    let (root, _project, loaded) = project_with(
        "preflight",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_000_200);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());

    let runtime_path = roots.stage_runtime_path("demo").unwrap();
    let mut runtime = stage_core::lifecycle::StageRuntime::new("demo", 1_790_000_200);
    runtime.state = stage_core::lifecycle::StageState::Ready;
    runtime.epoch = 3;
    stage_engine::state::RuntimeStore::new(runtime_path.clone())
        .save(&runtime)
        .unwrap();
    let run_id = "run-20261220T153200Z-a1b2c3d4";
    let error = engine
        .run_test(&request(run_id, &loaded, plan.clone(), ModeId::Twin))
        .unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::LifecycleInvalidTransition
    );
    assert_eq!(error.code.exit(), 97);
    assert!(!roots.host_lease_path().exists());
    assert!(!roots.journal_path().exists());
    let stage_lock = stage_engine::locks::StageLock::new(&roots.runtime_root, "demo").unwrap();
    assert!(
        stage_lock.path().exists(),
        "idle stage lock file must remain in place"
    );
    assert!(
        stage_lock.holder().unwrap().is_none(),
        "released stage lock must have no holder record"
    );
    assert!(!roots.evidence_root.join("staging").exists());
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    assert!(!snapshot.account_verified);
    let saved = stage_engine::state::RuntimeStore::new(runtime_path)
        .load("demo", 1_790_000_200)
        .unwrap();
    assert_eq!(saved.state, stage_core::lifecycle::StageState::Ready);
    assert_eq!(saved.epoch, 3);
    stage_testkit::cleanup_temp_root(&root);

    let (root, _project, loaded) = project_with(
        "lease-conflict",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_000_300);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let lease = stage_engine::locks::HostLease::new(roots.host_lease_path());
    lease
        .acquire(
            "other:op",
            "op",
            "other",
            "busy",
            60,
            1_790_000_300,
            platform.bundle().probe.as_ref(),
        )
        .unwrap();
    let error = engine
        .run_test(&request(
            "run-20261220T153300Z-a1b2c3d4",
            &loaded,
            plan.clone(),
            ModeId::Twin,
        ))
        .unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::PolicyLeaseConflict
    );
    assert_eq!(error.code.exit(), 97);
    assert_eq!(error.details["holder"]["owner"], "other:op");
    assert!(!roots.stage_runtime_path("demo").unwrap().exists());
    assert!(!roots.journal_path().exists());
    assert!(!roots.evidence_root.join("staging").exists());
    assert!(roots.host_lease_path().exists());
    lease.release("other:op", "op").unwrap();
    stage_testkit::cleanup_temp_root(&root);

    let (root, _project, loaded) = project_with(
        "stage-lock",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_000_400);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let lock = stage_engine::locks::StageLock::new(&roots.runtime_root, "demo").unwrap();
    lock.acquire(
        "other:op",
        "op",
        std::process::id(),
        1_790_000_400,
        platform.bundle().probe.as_ref(),
    )
    .unwrap();
    let error = engine
        .run_test(&request(
            "run-20261220T153400Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap_err();
    assert_eq!(error.code, stage_core::error::ErrorCode::DaemonBusy);
    assert!(!roots.host_lease_path().exists());
    assert!(!roots.journal_path().exists());
    assert!(!roots.evidence_root.join("staging").exists());
    assert!(lock.path().exists());
    lock.release("other:op", "op").unwrap();
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn setup_failure_skips_tests_runs_teardown_and_exits_5_with_error_result() {
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
hooks:
  setup:
    - name: broken-setup
      run: ./scripts/setup.sh
      timeout: 10s
  teardown:
    - name: always-teardown
      run: ./scripts/teardown.sh
      timeout: 10s
tests:
  - name: first
    run: ./tests/smoke.sh
    timeout: 10s
  - name: second
    run: ./tests/smoke.sh
    timeout: 10s
"#;
    let (root, _project, loaded) = project_with(
        "setup-fail",
        yaml,
        &[
            (
                "scripts/setup.sh",
                "#!/bin/sh\necho setup-out\necho setup-err >&2\nexit 3\n",
            ),
            (
                "scripts/teardown.sh",
                "#!/bin/sh\necho teardown-ran\nexit 0\n",
            ),
            ("tests/smoke.sh", SMOKE_PASS),
        ],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_000_500);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T153500Z-a1b2c3d4";
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(!outcome.envelope.ok);
    assert_eq!(outcome.envelope.exit_code(), 5);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(
        outcome.envelope.errors[0].code.as_str(),
        "test.setup_failed"
    );
    assert_eq!(outcome.verdict.result, RunResult::Error);
    assert_eq!(outcome.verdict.tests.len(), 2);
    for test in &outcome.verdict.tests {
        assert_eq!(test.status, TestStatus::Skipped);
        assert_eq!(test.skipped_reason.as_deref(), Some("test.setup_failed"));
    }
    assert_eq!(outcome.cleanup.status.as_str(), "clean");
    assert!(outcome.cleanup.verified);
    assert!(!outcome.partial_state.present);
    let bundle = verify_bundle(&outcome.bundle_path.unwrap()).unwrap();
    assert_eq!(bundle.result, RunResult::Error);
    assert_eq!(bundle.verdict.rc, i32::from(outcome.envelope.exit_code()));
    let logs = all_text_under(&bundle.path.join("logs"));
    assert!(logs.contains("setup-out"));
    assert!(logs.contains("setup-err"));
    assert!(logs.contains("teardown-ran"));
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    assert!(!roots.host_lease_path().exists());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn retries_follow_declared_policy_and_mark_attempts_and_flake() {
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
environment:
  fixture_home: ./fixtures/profile
tests:
  - name: retry
    run: ./tests/retry.sh
    timeout: 10s
    retries:
      max: 1
      on: [75]
  - name: noderetry
    run: ./tests/noderetry.sh
    timeout: 10s
    retries:
      max: 2
      on: [75]
"#;
    let (root, _project, loaded) = project_with(
        "retries",
        yaml,
        &[
            (
                "tests/retry.sh",
                "#!/bin/sh\nset -eu\nif [ -f \"$HOME/attempts\" ]; then exit 0; fi\ntouch \"$HOME/attempts\"\nexit 75\n",
            ),
            ("tests/noderetry.sh", "#!/bin/sh\nexit 42\n"),
        ],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_000_600);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let outcome = engine
        .run_test(&request(
            "run-20261220T153600Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap();
    assert_eq!(outcome.envelope.exit_code(), 1);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(outcome.verdict.result, RunResult::Fail);
    let retried = &outcome.verdict.tests[0];
    assert_eq!(retried.status, TestStatus::Pass);
    assert_eq!(retried.attempts.len(), 2);
    assert_eq!(retried.attempts[0].status, TestStatus::Fail);
    assert_eq!(retried.attempts[0].exit_code, Some(75));
    assert_eq!(retried.attempts[1].status, TestStatus::Pass);
    assert!(retried.flake);
    assert!(retried.passed_after_retry);
    let not_retried = &outcome.verdict.tests[1];
    assert_eq!(not_retried.status, TestStatus::Fail);
    assert_eq!(not_retried.attempts.len(), 1);
    assert_eq!(not_retried.attempts[0].exit_code, Some(42));
    assert!(!not_retried.flake);
    assert!(outcome
        .verdict
        .degraded
        .iter()
        .any(|item| item == "test.flaky:retry"));
    assert!(outcome
        .verdict
        .errors
        .iter()
        .any(|item| item.code == stage_core::error::ErrorCode::TestAssertionFailed));
    assert_eq!(outcome.cleanup.status.as_str(), "clean");
    let bundle = verify_bundle(&outcome.bundle_path.unwrap()).unwrap();
    assert_eq!(bundle.verdict.result, RunResult::Fail);
    assert_eq!(bundle.verdict.rc, i32::from(outcome.envelope.exit_code()));
    let persisted = &bundle.verdict.tests[0];
    assert_eq!(persisted.attempts.len(), 2);
    assert!(persisted.flake);
    assert!(!roots.host_lease_path().exists());
    stage_testkit::cleanup_temp_root(&root);
}

fn pid_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .arg("-0")
        .arg(pid.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn artifact_text(bundle: &Path, manifest: &Value, source_suffix: &str) -> String {
    let artifact = manifest["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|artifact| {
            artifact["source_path"]
                .as_str()
                .map(|path| path.ends_with(source_suffix))
                .unwrap_or(false)
        })
        .unwrap();
    fs::read_to_string(bundle.join(artifact["path"].as_str().unwrap())).unwrap()
}

#[test]
fn test_timeout_kills_process_tree_exits_98_and_records_timeout_status() {
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: hangs
    run: ./tests/hang.sh
    timeout: 1s
    artifacts:
      - path: reports/child.pid
        required: true
"#;
    let script = "#!/bin/sh\nset -eu\nmkdir -p \"$STAGE_WORKSPACE/reports\"\nsleep 30 &\necho $! > \"$STAGE_WORKSPACE/reports/child.pid\"\nwait\n";
    let (root, _project, loaded) = project_with("timeout", yaml, &[("tests/hang.sh", script)]);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_000_700);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T153700Z-a1b2c3d4";
    let started = std::time::Instant::now();
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(8),
        "timeout took {elapsed:?}"
    );
    assert!(!outcome.envelope.ok);
    assert_eq!(outcome.envelope.exit_code(), 98);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(outcome.envelope.errors[0].code.as_str(), "timeout.test");
    assert_eq!(outcome.verdict.result, RunResult::Fail);
    let test = &outcome.verdict.tests[0];
    assert_eq!(test.status, TestStatus::Timeout);
    assert_eq!(test.attempts.len(), 1);
    assert!(test.attempts[0].timed_out);
    assert_eq!(outcome.cleanup.status.as_str(), "clean");
    let bundle_path = outcome.bundle_path.clone().unwrap();
    let bundle = verify_bundle(&bundle_path).unwrap();
    assert_eq!(bundle.result, RunResult::Fail);
    assert_eq!(bundle.verdict.rc, i32::from(outcome.envelope.exit_code()));
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(bundle_path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    let pid_text = artifact_text(&bundle_path, &manifest, "reports/child.pid");
    let pid: u32 = pid_text.trim().parse().unwrap();
    assert!(!pid_alive(pid), "child process {pid} survived timeout kill");
    assert!(!platform.snapshot().session_present);
    assert!(!platform.snapshot().viewer_connected);
    assert!(!roots.host_lease_path().exists());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn cancellation_kills_process_tree_runs_teardown_exits_9_and_preserves_cleanup() {
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
hooks:
  teardown:
    - name: after-cancel
      run: ./scripts/teardown.sh
      timeout: 10s
tests:
  - name: long
    run: ./tests/long.sh
    timeout: 30s
    artifacts:
      - path: reports/child.pid
        required: true
"#;
    let script = "#!/bin/sh\nset -eu\nmkdir -p \"$STAGE_WORKSPACE/reports\"\nsleep 30 &\necho $! > \"$STAGE_WORKSPACE/reports/child.pid\"\nprintf 'ready\\n' > \"$STAGE_WORKSPACE/reports/ready\"\nwait\n";
    let (root, _project, loaded) = project_with(
        "cancel",
        yaml,
        &[
            ("tests/long.sh", script),
            (
                "scripts/teardown.sh",
                "#!/bin/sh\necho teardown-ran\nexit 0\n",
            ),
        ],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_000_800);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T153800Z-a1b2c3d4";
    let ready_path = roots
        .run_root(run_id)
        .unwrap()
        .join("workspace/reports/ready");
    let cancel_ready = ready_path.clone();
    let cancel: std::sync::Arc<dyn Fn() -> bool + Send + Sync> =
        std::sync::Arc::new(move || cancel_ready.exists());
    let mut req = request(run_id, &loaded, plan, ModeId::Twin);
    req.cancel = Some(cancel);
    let outcome = engine.run_test(&req).unwrap();
    assert!(!outcome.envelope.ok);
    assert_eq!(outcome.envelope.exit_code(), 9);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(outcome.envelope.errors[0].code.as_str(), "cancel.requested");
    assert_eq!(outcome.verdict.result, RunResult::Cancelled);
    assert_eq!(outcome.verdict.tests[0].status, TestStatus::Interrupted);
    assert!(outcome.verdict.tests[0].attempts[0].cancelled);
    assert_eq!(outcome.cleanup.status.as_str(), "clean");
    assert!(outcome.cleanup.verified);
    assert!(!outcome.partial_state.present);
    assert!(!roots.pending_cleanup_path(run_id).unwrap().exists());
    let bundle_path = outcome.bundle_path.clone().unwrap();
    let verified = verify_bundle(&bundle_path).unwrap();
    assert_eq!(verified.result, RunResult::Cancelled);
    assert_eq!(verified.verdict.rc, i32::from(outcome.envelope.exit_code()));
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(bundle_path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    let pid_text = artifact_text(&bundle_path, &manifest, "reports/child.pid");
    let pid: u32 = pid_text.trim().parse().unwrap();
    assert!(!pid_alive(pid), "child process {pid} survived cancel kill");
    let logs = all_text_under(&bundle_path.join("logs"));
    assert!(logs.contains("teardown-ran"));
    assert!(!platform.snapshot().session_present);
    assert!(!platform.snapshot().viewer_connected);
    assert!(!roots.host_lease_path().exists());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn cleanup_step_failures_exit_70_preserve_work_pass_and_leave_pending_cleanup() {
    use stage_testkit::FakeFaults;
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
"#;
    for (fault_name, faults, expected_code, check) in [
        (
            "restore",
            FakeFaults {
                fail_helper_restore: true,
                ..FakeFaults::default()
            },
            "cleanup.label_restore_failed",
            0,
        ),
        (
            "logout",
            FakeFaults {
                fail_session_logout: true,
                ..FakeFaults::default()
            },
            "cleanup.logout_failed",
            1,
        ),
        (
            "viewer",
            FakeFaults {
                fail_viewer_stop: true,
                ..FakeFaults::default()
            },
            "cleanup.verification_failed",
            2,
        ),
    ] {
        let (root, _project, loaded) =
            project_with(fault_name, yaml, &[("tests/smoke.sh", SMOKE_PASS)]);
        let plan = plan_for(&loaded, ModeId::Twin);
        let platform = FakePlatform::new(1_790_000_900);
        platform.set_faults(faults);
        let roots = EngineRoots::under(&root);
        let engine = Engine::new(roots.clone(), platform.bundle());
        let run_id = format!("run-20261220T153900Z-a1b2c3d{}", 4 + check);
        let outcome = engine
            .run_test(&request(&run_id, &loaded, plan, ModeId::Twin))
            .unwrap();
        assert!(!outcome.envelope.ok, "{fault_name}");
        assert_eq!(outcome.envelope.exit_code(), 70, "{fault_name}");
        assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
        assert_eq!(outcome.verdict.result, RunResult::Pass, "{fault_name}");
        assert_eq!(
            outcome.envelope.errors[0].code.as_str(),
            expected_code,
            "{fault_name}"
        );
        if check == 2 {
            assert!(outcome
                .envelope
                .errors
                .iter()
                .any(|item| item.code.as_str() == "cleanup.viewer_disconnect_failed"));
        }
        assert_eq!(outcome.cleanup.status.as_str(), "failed");
        assert!(!outcome.cleanup.verified);
        assert!(outcome.partial_state.present);
        assert!(!outcome.partial_state.safe_to_retry);
        assert!(outcome
            .partial_state
            .blocks
            .contains(&String::from("stage.test")));
        let marker = roots.pending_cleanup_path(&run_id).unwrap();
        assert!(marker.is_file(), "{fault_name}");
        let marker_value: Value =
            serde_json::from_str(&fs::read_to_string(&marker).unwrap()).unwrap();
        assert_eq!(marker_value["run_id"], run_id);
        assert!(marker_value["failed_steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| !step.as_str().unwrap().is_empty()));
        assert!(roots.host_lease_path().exists(), "{fault_name}");
        let runtime =
            stage_engine::state::RuntimeStore::new(roots.stage_runtime_path("demo").unwrap())
                .load("demo", 1_790_000_900)
                .unwrap();
        assert_eq!(runtime.state, stage_core::lifecycle::StageState::Failed);
        assert!(runtime.last_error().is_some());
        let verified = verify_bundle(&outcome.bundle_path.clone().unwrap()).unwrap();
        assert_eq!(verified.result, RunResult::Pass);
        assert_eq!(verified.verdict.rc, i32::from(outcome.envelope.exit_code()));
        assert_eq!(verified.verdict.cleanup.status.as_str(), "failed");
        assert!(verified.verdict.partial_state.present);
        assert_eq!(verified.verdict.console_verdict, "attention");
        let snapshot = platform.snapshot();
        if check == 0 {
            assert!(!snapshot.baseline_restored);
            assert_eq!(outcome.cleanup.residual.labels_restored, Some(false));
            assert_eq!(outcome.cleanup.residual.lease_held, Some(true));
            assert_eq!(outcome.cleanup.residual.session_present, Some(false));
        } else if check == 1 {
            assert!(snapshot.session_present);
            assert_eq!(outcome.cleanup.residual.session_present, Some(true));
            assert_eq!(outcome.cleanup.residual.lease_held, Some(true));
        } else {
            assert!(snapshot.viewer_connected);
            assert_eq!(outcome.cleanup.residual.viewer_connected, Some(true));
            assert_eq!(outcome.cleanup.residual.lease_held, Some(true));
        }
        stage_testkit::cleanup_temp_root(&root);
    }
}

#[test]
fn teardown_failure_exits_70_preserves_pass_result_and_writes_pending_marker() {
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
hooks:
  teardown:
    - name: broken-teardown
      run: ./scripts/teardown.sh
      timeout: 10s
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
"#;
    let (root, _project, loaded) = project_with(
        "teardown-fail",
        yaml,
        &[
            ("tests/smoke.sh", SMOKE_PASS),
            ("scripts/teardown.sh", "#!/bin/sh\nexit 4\n"),
        ],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_001_000);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T154000Z-a1b2c3d4";
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(!outcome.envelope.ok);
    assert_eq!(outcome.envelope.exit_code(), 70);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(
        outcome.envelope.errors[0].code.as_str(),
        "cleanup.teardown_failed"
    );
    assert_eq!(outcome.verdict.result, RunResult::Pass);
    assert_eq!(outcome.verdict.tests[0].status, TestStatus::Pass);
    assert_eq!(outcome.cleanup.status.as_str(), "failed");
    assert!(outcome.partial_state.present);
    let marker = roots.pending_cleanup_path(run_id).unwrap();
    assert!(marker.is_file());
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    assert!(snapshot.baseline_restored);
    let verified = verify_bundle(&outcome.bundle_path.clone().unwrap()).unwrap();
    assert_eq!(verified.result, RunResult::Pass);
    assert_eq!(verified.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(verified.verdict.cleanup.status.as_str(), "failed");
    assert!(verified
        .verdict
        .cleanup
        .steps
        .iter()
        .any(|step| step.step == "teardown:broken-teardown"
            && step.status == stage_core::error::CleanupStepStatus::Failed));
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn managed_run_records_fake_clock_timestamps_and_evidence_metadata_contracts() {
    let (root, _project, loaded) =
        project_with("clock", &simple_yaml(""), &[("tests/smoke.sh", SMOKE_PASS)]);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_797_781_380);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T154300Z-a1b2c3d4";
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(outcome.envelope.ok);
    let bundle_path = outcome.bundle_path.unwrap();
    let run: Value =
        serde_json::from_str(&fs::read_to_string(bundle_path.join("run.json")).unwrap()).unwrap();
    assert_eq!(run["created_at"], "2026-12-20T15:43:00Z");
    assert_eq!(run["started_at"], "2026-12-20T15:43:00Z");
    assert_eq!(run["ended_at"], "2026-12-20T15:43:00Z");
    let fingerprint: Value =
        serde_json::from_str(&fs::read_to_string(bundle_path.join("fingerprint.json")).unwrap())
            .unwrap();
    assert_eq!(fingerprint["schema_version"], 2);
    assert_eq!(fingerprint["mode_metadata"]["mode"], "twin");
    assert_eq!(fingerprint["mode_metadata"]["display"]["width_pt"], 1800);
    assert_eq!(fingerprint["mode_contract_version"], 1);
    assert_eq!(fingerprint["extensions"]["backend"]["kind"], "fake");
    assert!(fingerprint["extensions"]["backend"]["version"].is_string());
    assert_eq!(fingerprint["extensions"]["os"]["state"], "unprobed");
    assert_eq!(fingerprint["extensions"]["host_key"]["state"], "unprobed");
    assert_eq!(fingerprint["extensions"]["sip"]["state"], "observed");
    assert_eq!(fingerprint["extensions"]["sip"]["value"], "full");
    assert_eq!(fingerprint["extensions"]["sip"]["source"], "simulated");
    let provenance: Value =
        serde_json::from_str(&fs::read_to_string(bundle_path.join("provenance.json")).unwrap())
            .unwrap();
    assert_eq!(provenance["schema_version"], 2);
    assert_eq!(provenance["protocol_version"], 2);
    assert_eq!(provenance["manifest_sha256"], loaded.manifest_sha256);
    assert_eq!(provenance["plan_hash"], plan_hash_of(&loaded));
    assert_eq!(provenance["backend"]["kind"], "fake");
    assert_eq!(provenance["sip"]["state"], "observed");
    assert_eq!(provenance["sip"]["value"], "full");
    assert_eq!(provenance["sip"]["source"], "simulated");
    assert_eq!(
        platform.bundle().info.host_facts().sip_posture.source(),
        Some(stage_core::observe::ObservationSource::Simulated)
    );
    let snapshot = platform.snapshot();
    assert!(snapshot.account_verified);
    assert!(snapshot.baseline_snapshotted);
    assert!(snapshot
        .helper_invocations
        .contains(&stage_engine::platform::HelperOperation::SnapshotBaseline));
    assert!(snapshot
        .helper_invocations
        .contains(&stage_engine::platform::HelperOperation::RestoreBaseline));
    assert!(snapshot
        .helper_invocations
        .contains(&stage_engine::platform::HelperOperation::VerifyBaseline));
    assert_eq!(snapshot.session_login_count, 1);
    assert_eq!(snapshot.viewer_start_count, 1);
    stage_testkit::cleanup_temp_root(&root);
}

fn plan_hash_of(loaded: &LoadedStagefile) -> String {
    plan_for(loaded, ModeId::Twin).plan_hash
}

#[test]
fn session_start_failure_runs_teardown_cleans_up_and_maps_environment_exit() {
    use stage_testkit::FakeFaults;
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
hooks:
  teardown:
    - name: after-session-failure
      run: ./scripts/teardown.sh
      timeout: 10s
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
"#;
    let (root, _project, loaded) = project_with(
        "session-fail",
        yaml,
        &[
            ("tests/smoke.sh", SMOKE_PASS),
            (
                "scripts/teardown.sh",
                "#!/bin/sh\necho teardown-ran\nexit 0\n",
            ),
        ],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_002_200);
    platform.set_faults(FakeFaults {
        fail_session_login: true,
        ..FakeFaults::default()
    });
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T154400Z-a1b2c3d4";
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(!outcome.envelope.ok);
    assert_eq!(outcome.envelope.exit_code(), 6);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(
        outcome.envelope.errors[0].code.as_str(),
        "session.start_failed"
    );
    assert_eq!(outcome.verdict.result, RunResult::Error);
    assert_eq!(outcome.verdict.tests[0].status, TestStatus::NotRun);
    assert_eq!(outcome.cleanup.status.as_str(), "clean");
    assert!(outcome.cleanup.verified);
    let bundle = verify_bundle(&outcome.bundle_path.unwrap()).unwrap();
    assert_eq!(bundle.verdict.rc, i32::from(outcome.envelope.exit_code()));
    let logs = all_text_under(&bundle.path.join("logs"));
    assert!(logs.contains("teardown-ran"));
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    assert!(snapshot.baseline_restored);
    assert!(!roots.host_lease_path().exists());
    let runtime = stage_engine::state::RuntimeStore::new(roots.stage_runtime_path("demo").unwrap())
        .load("demo", 1_790_002_200)
        .unwrap();
    assert_eq!(runtime.state, stage_core::lifecycle::StageState::Down);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn account_verification_failure_fails_preflight_before_any_side_effects() {
    use stage_testkit::FakeFaults;
    let (root, _project, loaded) = project_with(
        "account-fail",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_002_300);
    platform.set_faults(FakeFaults {
        fail_account_verify: true,
        ..FakeFaults::default()
    });
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let error = engine
        .run_test(&request(
            "run-20261220T154500Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::SessionAccountLocked
    );
    assert_eq!(error.code.exit(), 6);
    assert!(!roots.host_lease_path().exists());
    assert!(!roots.journal_path().exists());
    assert!(!roots.evidence_root.join("staging").exists());
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn viewer_capture_failure_degrades_evidence_without_masking_pass_or_cleanup() {
    use stage_testkit::FakeFaults;
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
    on_success: [screenshot, logs]
"#;
    let (root, _project, loaded) =
        project_with("capture-fail", yaml, &[("tests/smoke.sh", SMOKE_PASS)]);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_002_400);
    platform.set_faults(FakeFaults {
        fail_viewer_capture: true,
        ..FakeFaults::default()
    });
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let outcome = engine
        .run_test(&request(
            "run-20261220T154600Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap();
    assert!(outcome.envelope.ok);
    assert_eq!(outcome.envelope.exit_code(), 0);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(outcome.verdict.result, RunResult::Pass);
    assert_eq!(outcome.cleanup.status.as_str(), "clean");
    assert!(outcome
        .verdict
        .degraded
        .iter()
        .any(|item| item == "capture.screenshot.failed:smoke"));
    let bundle_path = outcome.bundle_path.unwrap();
    let capture: Value =
        serde_json::from_str(&fs::read_to_string(bundle_path.join("capture.json")).unwrap())
            .unwrap();
    let decisions = capture["decisions"].as_array().unwrap();
    assert!(decisions.iter().any(|decision| {
        decision["selector"] == "screenshot"
            && decision["status"] == "failed"
            && decision["reason"] == "capture_unavailable"
    }));
    assert!(decisions
        .iter()
        .any(|decision| decision["selector"] == "logs" && decision["status"] == "captured"));
    assert_eq!(platform.snapshot().capture_count, 0);
    assert!(!roots.host_lease_path().exists());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn cancel_with_cleanup_failure_exits_70_preserves_cancelled_work_and_retains_lease() {
    use stage_testkit::FakeFaults;
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: long
    run: ./tests/long.sh
    timeout: 30s
"#;
    let (root, _project, loaded) = project_with(
        "cancel-cleanup-fail",
        yaml,
        &[(
            "tests/long.sh",
            "#!/bin/sh\nset -eu\nprintf 'ready\\n' > \"$STAGE_WORKSPACE/ready\"\nexec sleep 30\n",
        )],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_002_500);
    platform.set_faults(FakeFaults {
        fail_helper_restore: true,
        ..FakeFaults::default()
    });
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T154700Z-a1b2c3d4";
    let ready_path = roots.run_root(run_id).unwrap().join("workspace/ready");
    let cancel_ready = ready_path.clone();
    let cancel: std::sync::Arc<dyn Fn() -> bool + Send + Sync> =
        std::sync::Arc::new(move || cancel_ready.exists());
    let mut req = request(run_id, &loaded, plan, ModeId::Twin);
    req.cancel = Some(cancel);
    let outcome = engine.run_test(&req).unwrap();
    assert_eq!(outcome.envelope.exit_code(), 70);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(outcome.verdict.result, RunResult::Cancelled);
    assert_eq!(outcome.verdict.tests[0].status, TestStatus::Interrupted);
    assert_eq!(
        outcome.envelope.errors[0].code.as_str(),
        "cleanup.label_restore_failed"
    );
    assert!(outcome.partial_state.present);
    assert!(roots.pending_cleanup_path(run_id).unwrap().is_file());
    assert!(roots.host_lease_path().exists());
    assert_eq!(outcome.cleanup.residual.lease_held, Some(true));
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn workspace_copy_inside_project_excludes_all_stage_roots_without_recursing() {
    let root = temp_root("inside-project");
    let project = root.join("project");
    create_private_dir_all(project.join("src"));
    fs::write(project.join("src/app.txt"), "app\n").unwrap();
    copy_fixtures(&project);
    let stage_dir = project.join(".stage");
    let roots = EngineRoots {
        state_root: stage_dir.join("state"),
        runtime_root: stage_dir.join("runtime"),
        evidence_root: stage_dir.join("evidence"),
        run_root_base: stage_dir.join("runs"),
        driver_cli: stage_dir.join("bin/stage-driver"),
    };
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
environment:
  fixture_home: ./fixtures/profile
workspace:
  source: .
  exclude: [.git]
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
"#;
    let loaded = load_project(&project, yaml);
    write_script(
        &project,
        "tests/smoke.sh",
        "#!/bin/sh\nset -eu\ntest -f \"$STAGE_WORKSPACE/src/app.txt\"\ntest ! -e \"$STAGE_WORKSPACE/.stage\"\ntest ! -e \"$STAGE_WORKSPACE/Stagefile.yaml.never\"\nexit 0\n",
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_002_600);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T154800Z-a1b2c3d4";
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    assert_eq!(outcome.verdict.result, RunResult::Pass);
    let verified = verify_bundle(&outcome.bundle_path.clone().unwrap()).unwrap();
    assert_eq!(verified.result, RunResult::Pass);
    assert!(!roots.evidence_root.join("staging").join(run_id).exists());
    assert!(!roots.host_lease_path().exists());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn background_survivor_is_drained_and_recorded_in_process_ledger() {
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: background
    run: ./tests/background.sh
    timeout: 10s
    artifacts:
      - path: reports/survivor.pid
        required: true
"#;
    let script = "#!/bin/sh\nset -eu\nmkdir -p \"$STAGE_WORKSPACE/reports\"\nsleep 30 &\necho $! > \"$STAGE_WORKSPACE/reports/survivor.pid\"\nexit 0\n";
    let (root, _project, loaded) =
        project_with("background", yaml, &[("tests/background.sh", script)]);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_002_700);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T154900Z-a1b2c3d4";
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    let bundle_path = outcome.bundle_path.clone().unwrap();
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(bundle_path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    let pid_text = artifact_text(&bundle_path, &manifest, "reports/survivor.pid");
    let pid: u32 = pid_text.trim().parse().unwrap();
    assert!(
        !platform.bundle().probe.alive(pid).unwrap(),
        "background survivor {pid} survived the run"
    );
    let ledger =
        stage_engine::supervisor::ProcessLedger::new(roots.state_root.join("processes.jsonl"));
    let entries = ledger.read_all().unwrap();
    assert!(entries.iter().any(|entry| entry.event == "started"));
    assert!(entries.iter().any(|entry| entry.event == "finished"));
    assert!(ledger
        .live_processes(platform.bundle().probe.as_ref())
        .unwrap()
        .is_empty());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn cleanup_stop_jobs_and_watchdogs_are_scoped_to_current_owner() {
    use stage_engine::supervisor::{ProcessKind, ProcessLedger, ProcessLedgerRecord};
    use std::os::unix::process::CommandExt;
    let (root, _project, loaded) = project_with(
        "stop-jobs",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_002_800);
    let roots = EngineRoots::under(&root);
    let ledger = ProcessLedger::new(roots.state_root.join("processes.jsonl"));
    let probe = platform.bundle().probe.clone();
    let run_id = "run-20261220T155000Z-a1b2c3d4";
    let owned_op = format!("{run_id}:stage.test");
    let spawn = || -> (std::process::Child, u32) {
        let mut command = std::process::Command::new("sleep");
        command.arg("30");
        command.process_group(0);
        let child = command.spawn().unwrap();
        let pid = child.id();
        (child, pid)
    };
    let mut children = Vec::new();
    let mut owned = Vec::new();
    let mut cross = Vec::new();
    for (kind, owner, stage, owned_process) in [
        (ProcessKind::Job, owned_op.as_str(), "demo", true),
        (ProcessKind::Watchdog, owned_op.as_str(), "demo", true),
        (ProcessKind::Job, "other-op", "demo", false),
        (ProcessKind::Watchdog, "other-op", "demo", false),
        (ProcessKind::Job, owned_op.as_str(), "other-stage", false),
    ] {
        let (child, pid) = spawn();
        ledger
            .append(&ProcessLedgerRecord {
                schema_version: 1,
                ts_unix: 1_790_002_800,
                event: String::from("started"),
                kind,
                pid,
                pgid: pid,
                start_identity: probe.start_identity(pid),
                argv_hash: String::from("sha256:test"),
                owner_op: String::from(owner),
                stage: String::from(stage),
                run_id: String::from(run_id),
                outcome: None,
            })
            .unwrap();
        if owned_process {
            owned.push(pid);
        } else {
            cross.push(pid);
        }
        children.push(child);
    }
    let engine = Engine::new(roots.clone(), platform.bundle());
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    let steps: Vec<(String, String)> = outcome
        .cleanup
        .steps
        .iter()
        .map(|step| (step.step.clone(), format!("{:?}", step.status)))
        .collect();
    assert!(
        steps
            .iter()
            .any(|(step, status)| step == "stop_jobs" && status == "Ok"),
        "{steps:?}"
    );
    assert!(
        steps
            .iter()
            .any(|(step, status)| step == "stop_watchdogs" && status == "Ok"),
        "{steps:?}"
    );
    for pid in &owned {
        assert!(
            !platform.bundle().probe.alive(*pid).unwrap(),
            "owned ledger process {pid} survived cleanup"
        );
    }
    for pid in &cross {
        assert!(
            platform.bundle().probe.alive(*pid).unwrap(),
            "cross-owner ledger process {pid} was killed by routine cleanup"
        );
        let _ignored = std::process::Command::new("kill")
            .arg("-KILL")
            .arg(format!("-{pid}"))
            .status();
    }
    for child in &mut children {
        let _ignored = child.wait();
    }
    let remaining = ledger
        .live_processes(platform.bundle().probe.as_ref())
        .unwrap();
    assert!(
        remaining.iter().all(|entry| !owned.contains(&entry.pid)),
        "{remaining:?}"
    );
    stage_testkit::cleanup_temp_root(&root);
}
#[test]
fn large_output_is_bounded_with_truncation_marker_and_warning() {
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: loud
    run: ./tests/loud.sh
    timeout: 10s
"#;
    let script = "#!/bin/sh\nhead -c 4000000 /dev/zero | tr '\\0' 'x'\nhead -c 4000000 /dev/zero | tr '\\0' 'y' >&2\nexit 0\n";
    let (root, _project, loaded) = project_with("large-output", yaml, &[("tests/loud.sh", script)]);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_002_900);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T155100Z-a1b2c3d4";
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    assert!(outcome.verdict.warnings.iter().any(
        |warning| warning.code == stage_core::error::ErrorCode::EvidenceArtifactBudgetExceeded
    ));
    assert!(outcome.envelope.warnings.iter().any(
        |warning| warning.code == stage_core::error::ErrorCode::EvidenceArtifactBudgetExceeded
    ));
    let bundle_path = outcome.bundle_path.unwrap();
    let logs_dir = bundle_path.join("logs/tests");
    let mut found_marker = false;
    let mut checked = false;
    for entry in fs::read_dir(&logs_dir).unwrap().filter_map(Result::ok) {
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) == Some("log") {
            let metadata = fs::metadata(&path).unwrap();
            assert!(
                metadata.len() < 3 * 1024 * 1024,
                "log {} is {} bytes",
                path.display(),
                metadata.len()
            );
            let text = fs::read_to_string(&path).unwrap();
            if text.contains("[truncated ") {
                found_marker = true;
            }
            checked = true;
        }
    }
    assert!(checked);
    assert!(found_marker);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn artifact_metadata_reports_redaction_truthfully_for_text_and_non_utf8() {
    let root = temp_root("artifact-redaction");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let secret_env = format!("STAGE_ART_SECRET_{}", std::process::id());
    let secret_value = String::from("sk-artifact-canary-987654321");
    std::env::set_var(&secret_env, &secret_value);
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
secrets:
  API_TOKEN:
    from: host-env
    name: __SECRET_ENV__
tests:
  - name: artifacts
    run: ./tests/artifacts.sh
    timeout: 10s
    artifacts:
      - path: reports/
        required: true
"#
    .replace("__SECRET_ENV__", &secret_env);
    let loaded = load_project(&project, yaml.as_ref());
    write_script(
        &project,
        "tests/artifacts.sh",
        "#!/bin/sh\nset -eu\nmkdir -p \"$STAGE_WORKSPACE/reports\"\nprintf 'token=%s\\n' \"$API_TOKEN\" > \"$STAGE_WORKSPACE/reports/secret.txt\"\nprintf '\\377\\376 token=%s' \"$API_TOKEN\" > \"$STAGE_WORKSPACE/reports/binary.dat\"\nexit 0\n",
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_003_000);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let outcome = engine
        .run_test(&request(
            "run-20261220T155200Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap();
    std::env::remove_var(&secret_env);
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    let bundle_path = outcome.bundle_path.unwrap();
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(bundle_path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    let artifacts = manifest["artifacts"].as_array().unwrap();
    let text_artifact = artifacts
        .iter()
        .find(|artifact| artifact["source_path"] == "reports/secret.txt")
        .unwrap();
    assert_eq!(text_artifact["redaction"], "redacted");
    assert_eq!(text_artifact["truncated"], false);
    let text_bytes = fs::read(bundle_path.join(text_artifact["path"].as_str().unwrap())).unwrap();
    let text = String::from_utf8(text_bytes).unwrap();
    assert!(!text.contains(&secret_value));
    assert!(text.contains("<REDACTED>"));
    let binary_artifact = artifacts
        .iter()
        .find(|artifact| artifact["source_path"] == "reports/binary.dat")
        .unwrap();
    assert_eq!(binary_artifact["redaction"], "redacted");
    assert_eq!(binary_artifact["media_type"], "application/octet-stream");
    let binary_bytes =
        fs::read(bundle_path.join(binary_artifact["path"].as_str().unwrap())).unwrap();
    assert!(binary_bytes.starts_with(&[0xff, 0xfe]));
    let binary_text = String::from_utf8_lossy(&binary_bytes);
    assert!(!binary_text.contains(&secret_value));
    assert!(binary_text.contains("<REDACTED>"));
    for artifact in artifacts {
        let bytes = fs::read(bundle_path.join(artifact["path"].as_str().unwrap())).unwrap();
        assert_eq!(artifact["bytes"].as_u64().unwrap(), bytes.len() as u64);
        assert_eq!(
            artifact["sha256"].as_str().unwrap(),
            stage_core::evidence_v2::sha256_hex(&bytes)
        );
    }
    assert_eq!(verify_bundle(&bundle_path).unwrap().result, RunResult::Pass);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn artifact_budget_truncates_files_marks_metadata_and_warns_without_masking_pass() {
    use stage_engine::engine::ArtifactBudget;
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: budget
    run: ./tests/budget.sh
    timeout: 10s
    artifacts:
      - path: reports/big.txt
        required: true
      - path: reports/second.txt
        required: true
"#;
    let script = "#!/bin/sh\nset -eu\nmkdir -p \"$STAGE_WORKSPACE/reports\"\nhead -c 100 /dev/zero | tr '\\0' 'a' > \"$STAGE_WORKSPACE/reports/big.txt\"\nhead -c 40 /dev/zero | tr '\\0' 'b' > \"$STAGE_WORKSPACE/reports/second.txt\"\nexit 0\n";
    let (root, _project, loaded) = project_with("budget", yaml, &[("tests/budget.sh", script)]);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_003_100);
    let roots = EngineRoots::under(&root);
    let engine = Engine::with_artifact_budget(
        roots.clone(),
        platform.bundle(),
        ArtifactBudget {
            single_bytes: 32,
            bundle_bytes: 50,
        },
    );
    let outcome = engine
        .run_test(&request(
            "run-20261220T155300Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    assert_eq!(outcome.cleanup.status.as_str(), "clean");
    let warning_count = outcome
        .verdict
        .warnings
        .iter()
        .filter(|warning| {
            warning.code == stage_core::error::ErrorCode::EvidenceArtifactBudgetExceeded
        })
        .count();
    assert!(warning_count >= 2, "{:?}", outcome.verdict.warnings);
    assert!(outcome.envelope.warnings.iter().any(|warning| {
        warning.code == stage_core::error::ErrorCode::EvidenceArtifactBudgetExceeded
    }));
    let bundle_path = outcome.bundle_path.unwrap();
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(bundle_path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    let artifacts = manifest["artifacts"].as_array().unwrap();
    let big = artifacts
        .iter()
        .find(|artifact| artifact["source_path"] == "reports/big.txt")
        .unwrap();
    let second = artifacts
        .iter()
        .find(|artifact| artifact["source_path"] == "reports/second.txt")
        .unwrap();
    assert_eq!(big["truncated"], true);
    assert_eq!(big["bytes"], 32);
    assert_eq!(second["truncated"], true);
    assert_eq!(second["bytes"], 18);
    let stored_total: u64 = artifacts
        .iter()
        .map(|artifact| artifact["bytes"].as_u64().unwrap())
        .sum();
    assert_eq!(stored_total, 50);
    for artifact in artifacts {
        let bytes = fs::read(bundle_path.join(artifact["path"].as_str().unwrap())).unwrap();
        assert_eq!(artifact["bytes"].as_u64().unwrap(), bytes.len() as u64);
    }
    assert_eq!(verify_bundle(&bundle_path).unwrap().result, RunResult::Pass);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn seal_destination_collision_is_reported_with_matching_verdict_rc() {
    let (root, _project, loaded) = project_with(
        "seal-fail",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_003_200);
    let roots = EngineRoots::under(&root);
    let run_id = "run-20261220T155400Z-a1b2c3d4";
    create_private_dir_all(roots.evidence_root.join("runs/twin").join(run_id));
    let engine = Engine::new(roots.clone(), platform.bundle());
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(!outcome.envelope.ok);
    assert_eq!(outcome.envelope.exit_code(), 6);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(
        outcome.envelope.errors[0].code.as_str(),
        "host.evidence_write_failed"
    );
    assert_eq!(
        outcome.verdict.rc,
        i32::from(outcome.envelope.exit_code()),
        "verdict rc must match consolidated envelope exit"
    );
    assert!(outcome.bundle_path.is_none());
    assert_eq!(outcome.cleanup.status.as_str(), "clean");
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    assert!(!roots.host_lease_path().exists());
    assert!(
        stage_engine::locks::StageLock::new(&roots.runtime_root, "demo")
            .unwrap()
            .holder()
            .unwrap()
            .is_none()
    );
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn journal_write_failure_mid_run_is_recorded_as_harness_error() {
    let root = temp_root("journal-fail");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let roots = EngineRoots::under(&root);
    let journal_path = roots.journal_path();
    let yaml = simple_yaml(&format!(
        "  env:\n    JOURNAL_PATH: {}\n",
        journal_path.to_string_lossy()
    ));
    let loaded = load_project(&project, yaml.as_ref());
    write_script(
        &project,
        "tests/smoke.sh",
        "#!/bin/sh\nset -eu\nrm -f \"$JOURNAL_PATH\"\nmkdir \"$JOURNAL_PATH\"\nexit 0\n",
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_003_300);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T155500Z-a1b2c3d4";
    let error = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HostIoError,
        "{error:?}"
    );
    let durable = error.durable_write.as_ref().expect("typed durable error");
    assert_eq!(
        durable.class,
        stage_core::durable::DurableWriteClass::Authoritative
    );
    assert_eq!(durable.boundary, "journal.tail_repair");
    assert!(
        error.message.contains("open journal for repair"),
        "real durable write error must be surfaced: {error:?}"
    );
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn event_write_failure_is_recorded_not_ignored() {
    let root = temp_root("events-fail");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let roots = EngineRoots::under(&root);
    let run_id = "run-20261220T155600Z-a1b2c3d4";
    let events_path = roots
        .evidence_root
        .join("staging")
        .join(run_id)
        .join("events.ndjson");
    let yaml = simple_yaml(&format!(
        "  env:\n    EVENTS_PATH: {}\n",
        events_path.to_string_lossy()
    ));
    let loaded = load_project(&project, yaml.as_ref());
    write_script(
        &project,
        "tests/smoke.sh",
        "#!/bin/sh\nset -eu\nrm -f \"$EVENTS_PATH\"\nmkdir \"$EVENTS_PATH\"\nexit 0\n",
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_003_400);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let error = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HostEvidenceWriteFailed,
        "{error:?}"
    );
    let durable = error.durable_write.as_ref().expect("typed durable error");
    assert_eq!(
        durable.class,
        stage_core::durable::DurableWriteClass::Authoritative
    );
    assert_eq!(durable.boundary, "evidence.append_event");
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn fake_backend_rejects_non_twin_mode_explicitly_before_side_effects() {
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: twin
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
"#;
    let (root, _project, loaded) =
        project_with("fake-mode", yaml, &[("tests/smoke.sh", SMOKE_PASS)]);
    let plan = plan_for(&loaded, ModeId::Shadow);
    let platform = FakePlatform::new(1_790_003_500);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T155700Z-a1b2c3d4";
    let error = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Shadow))
        .unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::CapabilityModeUnavailable
    );
    assert_eq!(error.code.exit(), 7);
    assert_eq!(error.details["backend"]["kind"], "fake");
    assert_eq!(error.details["requested_mode"], "shadow");
    assert!(!roots.host_lease_path().exists());
    assert!(!roots.journal_path().exists());
    assert!(!roots.evidence_root.join("staging").exists());
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    stage_testkit::cleanup_temp_root(&root);
    assert!(FakePlatform::for_mode(ModeId::Shadow, 1).is_err());
}

#[test]
fn secrets_resolve_only_through_platform_trait() {
    use stage_core::error::{ErrorCode, Phase};
    use stage_core::stagefile::schema::SecretRef;
    use stage_engine::platform::SecretsProvider;
    struct StubSecrets;
    impl SecretsProvider for StubSecrets {
        fn resolve(
            &self,
            _reference: &SecretRef,
            _project_root: &Path,
        ) -> Result<String, StageErrorResult> {
            Ok(String::from("sk-provided-by-platform"))
        }
    }
    type StageErrorResult = stage_core::error::StageError;
    let root = temp_root("secret-trait");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
secrets:
  API_TOKEN:
    from: host-env
    name: __UNSET_SECRET_ENV__
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
"#
    .replace(
        "__UNSET_SECRET_ENV__",
        &format!("STAGE_UNSET_SECRET_{}", std::process::id()),
    );
    let loaded = load_project(&project, yaml.as_ref());
    write_script(
        &project,
        "tests/smoke.sh",
        "#!/bin/sh\nset -eu\ntest \"$API_TOKEN\" = \"sk-provided-by-platform\"\necho \"token=$API_TOKEN\"\nexit 0\n",
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_003_600);
    let mut bundle = platform.bundle();
    bundle.secrets = std::sync::Arc::new(StubSecrets);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), bundle);
    let outcome = engine
        .run_test(&request(
            "run-20261220T155800Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    let bundle_path = outcome.bundle_path.unwrap();
    let text = all_text_under(&bundle_path);
    assert!(!text.contains("sk-provided-by-platform"));
    assert!(text.contains("<REDACTED>"));
    stage_testkit::cleanup_temp_root(&root);

    let root = temp_root("secret-missing");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let loaded = load_project(&project, yaml.as_ref());
    write_script(&project, "tests/smoke.sh", SMOKE_PASS);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_003_700);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let error = engine
        .run_test(&request(
            "run-20261220T155900Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::ConfigSecretMissing);
    assert_eq!(error.code.exit(), 2);
    assert!(!roots.host_lease_path().exists());
    assert!(!roots.journal_path().exists());
    assert!(!roots.evidence_root.join("staging").exists());
    stage_testkit::cleanup_temp_root(&root);
    let _ignored = Phase::Preflight;
}

#[test]
fn epoch_fencing_reloads_under_lock_and_rejects_stale_state() {
    use stage_core::error::{ErrorCode, StageError};
    use stage_core::stagefile::schema::SecretRef;
    use stage_engine::platform::SecretsProvider;
    use stage_engine::state::RuntimeStore;
    struct MutatingSecrets {
        runtime_path: PathBuf,
    }
    impl SecretsProvider for MutatingSecrets {
        fn resolve(
            &self,
            _reference: &SecretRef,
            _project_root: &Path,
        ) -> Result<String, StageError> {
            let store = RuntimeStore::new(&self.runtime_path);
            let mut runtime = store.load("demo", 1_790_003_800).unwrap();
            runtime.epoch += 1;
            runtime.updated_at_unix = 1_790_003_801;
            store.save(&runtime).unwrap();
            Ok(String::from("sk-epoch-race"))
        }
    }
    let root = temp_root("epoch-fence");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
secrets:
  API_TOKEN:
    from: host-env
    name: STAGE_EPOCH_SECRET
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
"#;
    let loaded = load_project(&project, yaml);
    write_script(&project, "tests/smoke.sh", SMOKE_PASS);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_003_800);
    let roots = EngineRoots::under(&root);
    let runtime_path = roots.stage_runtime_path("demo").unwrap();
    let mut bundle = platform.bundle();
    bundle.secrets = std::sync::Arc::new(MutatingSecrets {
        runtime_path: runtime_path.clone(),
    });
    let engine = Engine::new(roots.clone(), bundle);
    let run_id = "run-20261220T160000Z-a1b2c3d4";
    let error = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::DaemonStateStale);
    assert!(!roots.journal_path().exists());
    assert!(!roots.evidence_root.join("staging").exists());
    assert!(!roots.host_lease_path().exists());
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn concurrent_stage_test_runs_serialize_with_single_winner_and_clean_residuals() {
    let (root, _project, loaded) = project_with(
        "concurrent-run",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let roots = EngineRoots::under(&root);
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for index in 0..2 {
        let roots = roots.clone();
        let loaded = loaded.clone();
        let plan = plan.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            let platform = FakePlatform::new(1_790_003_900);
            let engine = Engine::new(roots, platform.bundle());
            barrier.wait();
            let run_id = format!("run-20261220T16010{}Z-a1b2c3d4", index);
            engine.run_test(&request(&run_id, &loaded, plan, ModeId::Twin))
        }));
    }
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let successes = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(
        successes,
        1,
        "{:?}",
        results
            .iter()
            .map(|r| r.as_ref().map(|o| &o.envelope.errors))
            .collect::<Vec<_>>()
    );
    let error = results
        .iter()
        .find_map(|result| result.as_ref().err())
        .unwrap();
    assert!(
        matches!(
            error.code,
            stage_core::error::ErrorCode::PolicyLeaseConflict
                | stage_core::error::ErrorCode::DaemonBusy
                | stage_core::error::ErrorCode::DaemonStateStale
        ),
        "{error:?}"
    );
    let listed = stage_core::evidence_v2::list_bundles(&roots.evidence_root).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].verified);
    assert_eq!(listed[0].integrity, "not_checked");
    assert!(!roots.host_lease_path().exists());
    assert!(
        stage_engine::locks::StageLock::new(&roots.runtime_root, "demo")
            .unwrap()
            .holder()
            .unwrap()
            .is_none()
    );
    let runtime = stage_engine::state::RuntimeStore::new(roots.stage_runtime_path("demo").unwrap())
        .load("demo", 1_790_003_900)
        .unwrap();
    assert_eq!(runtime.state, stage_core::lifecycle::StageState::Down);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn tests_run_lock_release_does_not_unlink_inode_held_open_by_waiter() {
    use std::fs::{OpenOptions, TryLockError};
    use std::sync::{Arc, Condvar, Mutex as StdMutex};
    let (root, _project, loaded) = project_with(
        "split-brain-lock",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let roots = EngineRoots::under(&root);
    let now = 1_790_003_960;
    let runtime_path = roots.stage_runtime_path("demo").unwrap();
    let lock_path = roots.runtime_root.join("locks/stage-demo.lock");
    let entered = Arc::new((StdMutex::new(false), Condvar::new()));
    let release = Arc::new((StdMutex::new(false), Condvar::new()));
    let platform = FakePlatform::new(now);
    let entered_hook = entered.clone();
    let release_hook = release.clone();
    platform.set_metadata_hook(Some(Arc::new(move || {
        {
            let (entered_lock, entered_cond) = &*entered_hook;
            let mut entered_guard = entered_lock.lock().unwrap();
            *entered_guard = true;
            entered_cond.notify_all();
        }
        let (release_lock, release_cond) = &*release_hook;
        let mut released_guard = release_lock.lock().unwrap();
        while !*released_guard {
            released_guard = release_cond.wait(released_guard).unwrap();
        }
        create_private_dir_all(runtime_path.parent().unwrap());
        fs::write(&runtime_path, b"{broken").unwrap();
    })));
    let holder_bundle = platform.bundle();
    let holder_roots = roots.clone();
    let holder_loaded = loaded.clone();
    let holder_plan = plan.clone();
    let holder = std::thread::spawn(move || {
        let engine = Engine::new(holder_roots, holder_bundle);
        engine.run_test(&request(
            "run-20261220T160451Z-a1b2c3d4",
            &holder_loaded,
            holder_plan,
            ModeId::Twin,
        ))
    });
    {
        let (entered_lock, entered_cond) = &*entered;
        let mut entered_guard = entered_lock.lock().unwrap();
        while !*entered_guard {
            entered_guard = entered_cond.wait(entered_guard).unwrap();
        }
    }
    // Waiter B opens the held lock inode before A releases it via the tests.run
    // precheck-failure path.
    let waiter = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    {
        let (release_lock, release_cond) = &*release;
        let mut released_guard = release_lock.lock().unwrap();
        *released_guard = true;
        release_cond.notify_all();
    }
    assert!(
        holder.join().unwrap().is_err(),
        "holder must fail precheck after corrupting runtime state"
    );
    // C acquires the stage lock after A releases. B must not be able to lock the
    // old inode while C holds the path; both cannot hold.
    let lock_c = stage_engine::locks::StageLock::new(&roots.runtime_root, "demo").unwrap();
    let probe = stage_engine::platform::SystemProcessProbe;
    let holder_c = lock_c
        .acquire("c:op-c", "op-c", std::process::id(), now + 1, &probe)
        .unwrap();
    assert_eq!(holder_c.owner, "c:op-c");
    assert!(
        matches!(waiter.try_lock(), Err(TryLockError::WouldBlock)),
        "waiter B must not acquire the old inode while C holds the stage lock"
    );
    lock_c.release("c:op-c", "op-c").unwrap();
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn paused_tests_run_after_lease_acquire_blocks_challenger_with_lease_conflict() {
    use std::sync::{Arc, Condvar, Mutex as StdMutex};
    for (holder_suffix, challenger_suffix) in [("0", "1"), ("1", "0")] {
        let (root, _project, loaded) = project_with(
            &format!("paused-race-{holder_suffix}"),
            &simple_yaml(""),
            &[("tests/smoke.sh", SMOKE_PASS)],
        );
        let plan = plan_for(&loaded, ModeId::Twin);
        let roots = EngineRoots::under(&root);
        let now = 1_790_003_950;
        let entered = Arc::new((StdMutex::new(false), Condvar::new()));
        let release = Arc::new((StdMutex::new(false), Condvar::new()));
        let holder_platform = FakePlatform::new(now);
        let entered_hook = entered.clone();
        let release_hook = release.clone();
        holder_platform.set_metadata_hook(Some(Arc::new(move || {
            {
                let (entered_lock, entered_cond) = &*entered_hook;
                let mut entered_guard = entered_lock.lock().unwrap();
                *entered_guard = true;
                entered_cond.notify_all();
            }
            let (release_lock, release_cond) = &*release_hook;
            let mut released_guard = release_lock.lock().unwrap();
            while !*released_guard {
                released_guard = release_cond.wait(released_guard).unwrap();
            }
        })));
        let holder_platform_for_hook = holder_platform;
        let holder_bundle = holder_platform_for_hook.bundle();
        let holder_roots = roots.clone();
        let holder_loaded = loaded.clone();
        let holder_plan = plan.clone();
        let holder_run_id = format!("run-20261220T16015{holder_suffix}Z-a1b2c3d4");
        let holder = std::thread::spawn(move || {
            let engine = Engine::new(holder_roots, holder_bundle);
            engine.run_test(&request(
                &holder_run_id,
                &holder_loaded,
                holder_plan,
                ModeId::Twin,
            ))
        });
        {
            let (entered_lock, entered_cond) = &*entered;
            let mut entered_guard = entered_lock.lock().unwrap();
            while !*entered_guard {
                entered_guard = entered_cond.wait(entered_guard).unwrap();
            }
        }
        let challenger_platform = FakePlatform::new(now);
        let challenger_engine = Engine::new(roots.clone(), challenger_platform.bundle());
        let challenger_run_id = format!("run-20261220T16015{challenger_suffix}Z-a1b2c3d4");
        let challenger =
            challenger_engine.run_test(&request(&challenger_run_id, &loaded, plan, ModeId::Twin));
        {
            let (release_lock, release_cond) = &*release;
            let mut released_guard = release_lock.lock().unwrap();
            *released_guard = true;
            release_cond.notify_all();
        }
        let holder_result = holder.join().unwrap();
        let error = challenger.expect_err("challenger must fail while holder owns the lease");
        assert_eq!(
            error.code,
            stage_core::error::ErrorCode::PolicyLeaseConflict,
            "holder={holder_suffix} challenger={challenger_suffix}: {error:?}"
        );
        let outcome = holder_result.expect("holder run must finish after release");
        assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
        stage_testkit::cleanup_temp_root(&root);
    }
}

#[test]
fn challenger_first_tests_run_after_lease_acquire_blocks_holder_with_lease_conflict() {
    use std::sync::{Arc, Condvar, Mutex as StdMutex};
    let (root, _project, loaded) = project_with(
        "challenger-first-race",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let roots = EngineRoots::under(&root);
    let now = 1_790_003_970;
    let entered = Arc::new((StdMutex::new(false), Condvar::new()));
    let release = Arc::new((StdMutex::new(false), Condvar::new()));
    let challenger_platform = FakePlatform::new(now);
    let entered_hook = entered.clone();
    let release_hook = release.clone();
    challenger_platform.set_metadata_hook(Some(Arc::new(move || {
        {
            let (entered_lock, entered_cond) = &*entered_hook;
            let mut entered_guard = entered_lock.lock().unwrap();
            *entered_guard = true;
            entered_cond.notify_all();
        }
        let (release_lock, release_cond) = &*release_hook;
        let mut released_guard = release_lock.lock().unwrap();
        while !*released_guard {
            released_guard = release_cond.wait(released_guard).unwrap();
        }
    })));
    let challenger_bundle = challenger_platform.bundle();
    let challenger_roots = roots.clone();
    let challenger_loaded = loaded.clone();
    let challenger_plan = plan.clone();
    let challenger = std::thread::spawn(move || {
        let engine = Engine::new(challenger_roots, challenger_bundle);
        engine.run_test(&request(
            "run-20261220T160551Z-a1b2c3d4",
            &challenger_loaded,
            challenger_plan,
            ModeId::Twin,
        ))
    });
    {
        let (entered_lock, entered_cond) = &*entered;
        let mut entered_guard = entered_lock.lock().unwrap();
        while !*entered_guard {
            entered_guard = entered_cond.wait(entered_guard).unwrap();
        }
    }
    let holder_platform = FakePlatform::new(now);
    let holder_engine = Engine::new(roots.clone(), holder_platform.bundle());
    let holder = holder_engine.run_test(&request(
        "run-20261220T160550Z-a1b2c3d4",
        &loaded,
        plan,
        ModeId::Twin,
    ));
    {
        let (release_lock, release_cond) = &*release;
        let mut released_guard = release_lock.lock().unwrap();
        *released_guard = true;
        release_cond.notify_all();
    }
    let challenger_result = challenger.join().unwrap();
    let error = holder.expect_err("holder arriving second must fail with lease conflict");
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::PolicyLeaseConflict,
        "{error:?}"
    );
    let outcome = challenger_result.expect("challenger run must finish after release");
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn injected_outcome_failed_append_surfaces_both_errors_and_requires_recovery() {
    use stage_engine::engine::{LifecycleRequest, LowLevelRunRequest};
    let now = 1_790_005_700;
    let (root, _project, loaded) = project_with(
        "injected-outcome-failed",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(now);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let up = engine
        .lifecycle_up(&LifecycleRequest {
            op_id: String::from("op-up-1"),
            stage: String::from("demo"),
            mode: ModeId::Twin,
            owner: String::from("owner-a"),
            idempotency_scope: None,
            params_hash: String::from("up-hash"),
            lease_ttl_secs: 60,
        })
        .unwrap();
    assert_eq!(up.state, stage_core::lifecycle::StageState::Ready);
    assert!(!roots.host_lease_path().exists());

    let low_request = LowLevelRunRequest {
        run_id: String::from("run-20261220T170100Z-a1b2c3d4"),
        op_id: String::from("op-low-1"),
        stage: String::from("demo"),
        mode: ModeId::Twin,
        owner: String::from("owner-a"),
        correlation_id: None,
        idempotency_scope: None,
        params_hash: String::from("low-hash"),
        loaded: loaded.clone(),
        plan: plan.clone(),
        selection: vec![String::from("missing-test")],
        exec: None,
        timeout_ms: 1000,
        cancel: None,
    };
    stage_core::durable::fail_next("journal.append_synced.outcome_failed");
    let error = engine.low_level_run(&low_request).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HarnessInternalError,
        "{error:?}"
    );
    assert_eq!(
        error.details["primary_code"],
        stage_core::error::ErrorCode::ConfigRunNotFound.as_str(),
        "{error:?}"
    );
    assert!(
        error.details["primary_message"]
            .as_str()
            .unwrap_or_default()
            .contains("not declared in the Stagefile"),
        "{error:?}"
    );
    let durable = error.durable_write.as_ref().expect("typed durable error");
    assert_eq!(
        durable.class,
        stage_core::durable::DurableWriteClass::Authoritative
    );
    assert_eq!(durable.boundary, "journal.append_synced.outcome_failed");
    assert!(
        error.message.contains("No space left on device"),
        "{error:?}"
    );
    let pending = stage_engine::journal::Journal::new(roots.journal_path())
        .pending_operations()
        .unwrap();
    assert!(
        pending.iter().any(|op| op.op_id == "op-low-1"),
        "{pending:?}"
    );

    let blocked = engine
        .run_test(&request(
            "run-20261220T170200Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap_err();
    assert_eq!(
        blocked.code,
        stage_core::error::ErrorCode::DaemonRecoveryRequired,
        "{blocked:?}"
    );
    assert_eq!(
        blocked.details["reason"], "recovery_required",
        "{blocked:?}"
    );
    assert_eq!(blocked.details["status"], "incomplete", "{blocked:?}");
    assert_eq!(blocked.details["recoverable"], true, "{blocked:?}");
    assert_eq!(blocked.details["op_id"], "op-low-1", "{blocked:?}");
    assert!(
        blocked.details["boundary"].as_str().is_some(),
        "{blocked:?}"
    );
    let blocked_up = engine
        .lifecycle_up(&LifecycleRequest {
            op_id: String::from("op-up-2"),
            stage: String::from("demo"),
            mode: ModeId::Twin,
            owner: String::from("owner-a"),
            idempotency_scope: None,
            params_hash: String::from("up-hash-2"),
            lease_ttl_secs: 60,
        })
        .unwrap_err();
    assert_eq!(
        blocked_up.code,
        stage_core::error::ErrorCode::DaemonRecoveryRequired,
        "{blocked_up:?}"
    );
    assert_eq!(
        blocked_up.details["reason"], "recovery_required",
        "{blocked_up:?}"
    );

    let recovery = engine.recover(now + 1000, 600).unwrap();
    assert!(recovery.errors.is_empty(), "{recovery:?}");
    let entries = stage_engine::journal::Journal::new(roots.journal_path())
        .read_all()
        .unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.op_id == "op-low-1"
                && matches!(
                    entry.event,
                    stage_engine::journal::JournalEvent::OutcomeFailed { .. }
                ))
            .count(),
        1
    );
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.op_id == "op-low-1"
                && matches!(
                    entry.event,
                    stage_engine::journal::JournalEvent::OpCompleted { .. }
                ))
            .count(),
        1
    );
    assert!(stage_engine::journal::Journal::new(roots.journal_path())
        .pending_operations()
        .unwrap()
        .is_empty());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn retry_reset_home_reseeds_run_home_from_fixture_template() {
    let root = temp_root("retry-reset-home");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let attempt_file = root.join("attempt.marker");
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
environment:
  fixture_home: ./fixtures/profile
  env:
    ATTEMPT_FILE: __ATTEMPT__
profiles:
  default:
    golden_home: true
tests:
  - name: retry-reset
    run: ./tests/retry.sh
    timeout: 10s
    retries:
      max: 1
      on: [75]
      reset_home: true
"#
    .replace("__ATTEMPT__", &attempt_file.to_string_lossy());
    let loaded = load_project(&project, yaml.as_ref());
    let script = "#!/bin/sh\nset -eu\nif [ ! -f \"$ATTEMPT_FILE\" ]; then\n  touch \"$ATTEMPT_FILE\"\n  echo mutated > \"$HOME/prefs.txt\"\n  touch \"$HOME/attempted\"\n  exit 75\nfi\ngrep -q '^seed$' \"$HOME/prefs.txt\"\ntest ! -e \"$HOME/attempted\"\nexit 0\n";
    write_script(&project, "tests/retry.sh", script);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_004_000);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T160200Z-a1b2c3d4";
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    let test = &outcome.verdict.tests[0];
    assert_eq!(test.status, TestStatus::Pass);
    assert_eq!(test.attempts.len(), 2);
    assert!(test.flake);
    assert_eq!(platform.snapshot().home_reset_count, 2);
    assert!(!roots.host_lease_path().exists());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn workspace_source_inside_stage_owned_root_is_refused_without_recursive_copy() {
    let root = temp_root("source-inside-root");
    let project = root.join("runs/project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let roots = EngineRoots {
        state_root: root.join("state"),
        runtime_root: root.join("runtime"),
        evidence_root: root.join("evidence"),
        run_root_base: root.join("runs"),
        driver_cli: root.join("bin/stage-driver"),
    };
    let loaded = load_project(&project, &simple_yaml(""));
    write_script(&project, "tests/smoke.sh", SMOKE_PASS);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_004_100);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T160300Z-a1b2c3d4";
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(!outcome.envelope.ok);
    assert!(outcome
        .envelope
        .errors
        .iter()
        .any(|error| error.code == stage_core::error::ErrorCode::HostIoError));
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(outcome.cleanup.status.as_str(), "clean");
    assert!(!roots.run_root(run_id).unwrap().join("workspace").exists());
    assert!(!roots.host_lease_path().exists());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn failing_verify_clean_leaves_unknown_residuals_and_never_grades_clean() {
    use stage_testkit::FakeFaults;
    let (root, _project, loaded) = project_with(
        "verify-clean-fail",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_004_200);
    platform.set_faults(FakeFaults {
        fail_verify_clean: true,
        ..FakeFaults::default()
    });
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T160400Z-a1b2c3d4";
    let outcome = engine
        .run_test(&request(run_id, &loaded, plan, ModeId::Twin))
        .unwrap();
    assert!(!outcome.envelope.ok);
    assert_eq!(outcome.envelope.exit_code(), 70);
    assert_eq!(outcome.verdict.result, RunResult::Pass);
    assert_eq!(outcome.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(outcome.cleanup.status.as_str(), "failed");
    assert!(!outcome.cleanup.verified);
    assert!(!outcome.cleanup.effective_verified());
    assert!(!outcome.cleanup.residual.verified_clean());
    assert_eq!(outcome.cleanup.residual.machine_state_drift, None);
    assert!(outcome.partial_state.present);
    assert!(roots.pending_cleanup_path(run_id).unwrap().is_file());
    assert!(roots.host_lease_path().exists());
    assert!(!outcome
        .verdict
        .checks
        .iter()
        .any(|check| check.id == "residual_verified" && check.passed));
    let verified = verify_bundle(&outcome.bundle_path.clone().unwrap()).unwrap();
    assert_eq!(verified.verdict.rc, i32::from(outcome.envelope.exit_code()));
    assert_eq!(verified.verdict.cleanup.residual.machine_state_drift, None);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn idempotency_view_failure_does_not_mask_committed_outcome_or_replay() {
    let root = temp_root("idem-fail");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let roots = EngineRoots::under(&root);
    let idem_path = roots.idempotency_path();
    let counter = root.join("counter.txt");
    let yaml = simple_yaml(&format!(
        "  env:\n    IDEMPOTENCY_PATH: {}\n    COUNTER_FILE: {}\n",
        idem_path.to_string_lossy(),
        counter.to_string_lossy()
    ));
    let loaded = load_project(&project, &yaml);
    write_script(
        &project,
        "tests/smoke.sh",
        "#!/bin/sh\nset -eu\nmkdir -p \"$IDEMPOTENCY_PATH\"\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_004_300);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T160500Z-a1b2c3d4";
    let mut req = request(run_id, &loaded, plan.clone(), ModeId::Twin);
    req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "h1-key",
    ));
    let outcome = engine
        .run_test(&req)
        .expect("materialized-view failure must not mask a committed journal outcome");
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    assert_eq!(outcome.verdict.rc, 0);
    let bundle_path = outcome.bundle_path.clone().unwrap();
    let verified = verify_bundle(&bundle_path).unwrap();
    assert_eq!(verified.verdict.rc, 0);
    let mut replay_req = request("run-20261220T160501Z-b1b2c3d4", &loaded, plan, ModeId::Twin);
    replay_req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "h1-key",
    ));
    let replay = engine.run_test(&replay_req).unwrap();
    assert_eq!(replay, outcome);
    assert_eq!(fs::read_to_string(&counter).unwrap().lines().count(), 1);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn uncommitted_seal_failure_is_reported_as_incomplete_on_replay() {
    let (root, _project, loaded) = project_with(
        "idem-seal-fail",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_004_400);
    let roots = EngineRoots::under(&root);
    let run_id = "run-20261220T160600Z-a1b2c3d4";
    create_private_dir_all(roots.evidence_root.join("runs/twin").join(run_id));
    let engine = Engine::new(roots.clone(), platform.bundle());
    let mut req = request(run_id, &loaded, plan.clone(), ModeId::Twin);
    req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "h1-seal-fail",
    ));
    let first = engine.run_test(&req).unwrap();
    assert!(!first.envelope.ok);
    assert_eq!(first.envelope.exit_code(), 6);
    assert_eq!(first.verdict.rc, i32::from(first.envelope.exit_code()));
    assert!(first.bundle_path.is_none());
    assert_eq!(first.envelope.evidence.bundle_id, None);
    let mut replay_req = request("run-20261220T160601Z-b1b2c3d4", &loaded, plan, ModeId::Twin);
    replay_req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "h1-seal-fail",
    ));
    let replay = engine.run_test(&replay_req).unwrap();
    assert_eq!(replay, first);
    assert_eq!(replay.run_id, run_id);
    assert!(replay.bundle_path.is_none());
    assert!(!replay.envelope.ok);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn non_utf8_declared_artifact_is_stored_as_binary_without_lossy_redaction() {
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: binary
    run: ./tests/binary.sh
    timeout: 10s
    artifacts:
      - path: reports/blob.bin
        required: true
"#;
    let script = "#!/bin/sh\nset -eu\nmkdir -p \"$STAGE_WORKSPACE/reports\"\nprintf '\\377\\000\\376\\001binary' > \"$STAGE_WORKSPACE/reports/blob.bin\"\nexit 0\n";
    let (root, _project, loaded) =
        project_with("binary-artifact", yaml, &[("tests/binary.sh", script)]);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_003_300);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let outcome = engine
        .run_test(&request(
            "run-20261220T155500Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    let bundle_path = outcome.bundle_path.unwrap();
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(bundle_path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    let artifact = manifest["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|artifact| artifact["source_path"] == "reports/blob.bin")
        .unwrap();
    assert_eq!(artifact["media_type"], "application/octet-stream");
    assert_eq!(artifact["redaction"], "none");
    assert_eq!(artifact["truncated"], false);
    let expected = b"\xff\x00\xfe\x01binary";
    let stored = fs::read(bundle_path.join(artifact["path"].as_str().unwrap())).unwrap();
    assert_eq!(stored, expected);
    assert_eq!(artifact["bytes"], expected.len() as u64);
    assert_eq!(
        artifact["sha256"],
        stage_core::evidence_v2::sha256_hex(expected)
    );
    assert_eq!(verify_bundle(&bundle_path).unwrap().result, RunResult::Pass);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn engine_count_budget_skips_excess_artifacts_and_warns_without_failing() {
    use stage_core::evidence_v2::ArtifactLimits;
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
tests:
  - name: many
    run: ./tests/many.sh
    timeout: 10s
    artifacts:
      - path: reports/a.txt
        required: true
      - path: reports/b.txt
        required: true
      - path: reports/c.txt
        required: true
"#;
    let script = "#!/bin/sh\nset -eu\nmkdir -p \"$STAGE_WORKSPACE/reports\"\nfor name in a b c; do echo \"$name\" > \"$STAGE_WORKSPACE/reports/$name.txt\"; done\nexit 0\n";
    let (root, _project, loaded) = project_with("count-budget", yaml, &[("tests/many.sh", script)]);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_003_400);
    let roots = EngineRoots::under(&root);
    let engine = Engine::with_artifact_limits(
        roots.clone(),
        platform.bundle(),
        ArtifactLimits {
            single_bytes: 1024 * 1024,
            bundle_bytes: 1024 * 1024,
            max_artifacts: 4,
        },
    );
    let outcome = engine
        .run_test(&request(
            "run-20261220T155600Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    assert!(outcome.verdict.warnings.iter().any(|warning| {
        warning.code == stage_core::error::ErrorCode::EvidenceArtifactBudgetExceeded
    }));
    let bundle_path = outcome.bundle_path.unwrap();
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(bundle_path.join("artifacts/manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["artifacts"].as_array().unwrap().len(), 2);
    assert_eq!(verify_bundle(&bundle_path).unwrap().result, RunResult::Pass);
    stage_testkit::cleanup_temp_root(&root);
}

fn crash_fixture(
    name: &str,
    now: u64,
) -> (
    stage_test_support::ShortTempRoot,
    EngineRoots,
    LoadedStagefile,
    stage_core::stagefile::Plan,
    PathBuf,
    FakePlatform,
) {
    let root = temp_root(name);
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let counter = root.join("counter.txt");
    let yaml = simple_yaml(&format!(
        "  env:\n    COUNTER_FILE: {}\n",
        counter.to_string_lossy()
    ));
    let loaded = load_project(&project, &yaml);
    write_script(
        &project,
        "tests/smoke.sh",
        "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let roots = EngineRoots::under(&root);
    let platform = FakePlatform::new(now);
    (root, roots, loaded, plan, counter, platform)
}

fn counter_lines(counter: &Path) -> usize {
    fs::read_to_string(counter)
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

#[test]
fn crash_between_every_durable_write_recovers_and_replays_consistently() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};

    let now = 1_790_005_000;
    let (root, roots, loaded, plan, _counter, platform) = crash_fixture("boundary-record", now);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_hook = recorded.clone();
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(Arc::new(
        move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            recorded_hook.lock().unwrap().push(boundary.to_owned());
        },
    ));
    let mut req = request(
        "run-20261220T161000Z-a1b2c3d4",
        &loaded,
        plan.clone(),
        ModeId::Twin,
    );
    req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "crash-key",
    ));
    let outcome = engine.run_test(&req).unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    let boundaries = recorded.lock().unwrap().clone();
    assert!(boundaries.len() > 10, "{boundaries:?}");
    for required in [
        "journal.append_synced.op_created",
        "journal.append_synced.outcome_pending",
        "evidence.seal_published",
        "journal.append_synced.outcome_committed",
        "journal.append_synced.op_completed",
    ] {
        assert!(
            boundaries.iter().any(|boundary| boundary == required),
            "missing boundary {required} in {boundaries:?}"
        );
    }
    stage_testkit::cleanup_temp_root(&root);

    for (index, boundary) in boundaries.iter().enumerate() {
        let run_id = format!("run-20261220T1610{:02}Z-a1b2c3d4", index);
        let (root, roots, loaded, plan, counter, platform) =
            crash_fixture(&format!("crash-{index}"), now);
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = calls.clone();
        let target = index;
        let hook = Arc::new(
            move |_boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                let call = hook_calls.fetch_add(1, Ordering::SeqCst);
                if call == target {
                    stage_core::durable::inject_crash();
                }
            },
        );
        let crash_engine =
            Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
        let mut req = request(&run_id, &loaded, plan.clone(), ModeId::Twin);
        req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
            0,
            "tests.run",
            "crash-key",
        ));
        let crashed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crash_engine.run_test(&req)));
        assert!(
            crashed.is_err(),
            "fault injection at boundary {index} ({boundary}) did not crash"
        );

        let engine = Engine::new(roots.clone(), platform.bundle());
        let report = engine
            .recover(now + 1000, 600)
            .unwrap_or_else(|err| panic!("recover failed after crash at {boundary}: {err:?}"));
        assert!(
            report
                .recovered_operations
                .iter()
                .all(|op| op.errors.is_empty()),
            "recovery errors at {boundary}: {report:?}"
        );
        assert!(
            !roots.host_lease_path().exists(),
            "host lease remained after recovery at {boundary}: {report:?}"
        );
        let mut replay_req = request(&format!("{run_id}-replay"), &loaded, plan, ModeId::Twin);
        replay_req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
            0,
            "tests.run",
            "crash-key",
        ));
        let replay = engine.run_test(&replay_req);
        match replay {
            Ok(outcome) => {
                let fresh_replay_id = format!("{run_id}-replay");
                assert!(
                    outcome.run_id == run_id || outcome.run_id == fresh_replay_id,
                    "unexpected replay run id {} at {boundary}",
                    outcome.run_id
                );
                let bundle_path = outcome
                    .bundle_path
                    .clone()
                    .unwrap_or_else(|| panic!("committed replay without bundle at {boundary}"));
                let verified = verify_bundle(&bundle_path)
                    .unwrap_or_else(|err| panic!("sealed bundle invalid at {boundary}: {err:?}"));
                assert_eq!(verified.run_id, outcome.run_id, "replay at {boundary}");
                assert_eq!(
                    verified.verdict.rc, outcome.verdict.rc,
                    "replay rc mismatch at {boundary}"
                );
                assert_eq!(
                    outcome.verdict.rc,
                    i32::from(outcome.envelope.exit_code()),
                    "verdict rc mismatch at {boundary}"
                );
                let events = fs::read_to_string(bundle_path.join("events.ndjson")).unwrap();
                let finalized = events
                    .lines()
                    .filter(|line| {
                        serde_json::from_str::<Value>(line)
                            .map(|value| value["type"] == "run.finalized")
                            .unwrap_or(false)
                    })
                    .count();
                assert_eq!(
                    finalized, 1,
                    "run.finalized must be emitted exactly once at {boundary}"
                );
            }
            Err(err) => {
                assert!(
                    matches!(
                        err.code,
                        stage_core::error::ErrorCode::DaemonStateStale
                            | stage_core::error::ErrorCode::HarnessEvidenceIntegrityFailed
                            | stage_core::error::ErrorCode::HostEvidenceWriteFailed
                    ),
                    "unexpected replay error at {boundary}: {err:?}"
                );
                assert_eq!(err.details["status"], "failed", "at {boundary}");
                assert_eq!(err.details["recoverable"], false, "at {boundary}");
            }
        }
        assert!(
            counter_lines(&counter) <= 1,
            "replay re-executed test after crash at {boundary}"
        );
        for summary in stage_core::evidence_v2::list_bundles(&roots.evidence_root).unwrap() {
            assert!(
                summary.error.is_none() && verify_bundle(&summary.path).is_ok(),
                "unverifiable bundle left after crash at {boundary}: {summary:?}"
            );
        }
        stage_testkit::cleanup_temp_root(&root);
    }
}

#[test]
fn crash_during_cleanup_failure_recovers_failed_retains_lease_and_marker() {
    use stage_testkit::FakeFaults;
    let now = 1_790_005_100;
    let (root, _project, loaded) = project_with(
        "crash-cleanup-fail",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(now);
    platform.set_faults(FakeFaults {
        fail_helper_restore: true,
        ..FakeFaults::default()
    });
    let roots = EngineRoots::under(&root);
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.phase.execute" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
    let run_id = "run-20261220T162000Z-a1b2c3d4";
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.run_test(&request(run_id, &loaded, plan, ModeId::Twin))
    }));
    assert!(crashed.is_err());
    let recovery = Engine::new(roots.clone(), platform.bundle());
    let report = recovery.recover(now + 1000, 600).unwrap();
    let op = report
        .recovered_operations
        .iter()
        .find(|op| op.run_id == run_id)
        .expect("crashed op recovered");
    assert!(!op.cleanup_verified);
    assert_eq!(op.to_state, "failed");
    assert!(roots.pending_cleanup_path(run_id).unwrap().is_file());
    assert!(roots.host_lease_path().exists());
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    assert!(!snapshot.baseline_restored);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn recovery_skips_pending_operation_while_host_claim_is_held_live() {
    let now = 1_790_005_200;
    let (root, roots, loaded, plan, _counter, platform) = crash_fixture("recover-live-claim", now);
    let run_id = "run-20261220T162100Z-a1b2c3d4";
    let op_id = format!("{run_id}:stage.test");
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.phase.execute" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
    let mut req = request(run_id, &loaded, plan.clone(), ModeId::Twin);
    req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "skip-key",
    ));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.run_test(&req)));
    assert!(crashed.is_err());
    let live_lease = stage_engine::locks::HostLease::new(roots.host_lease_path());
    live_lease
        .acquire(
            &format!("demo:{op_id}"),
            "live-op",
            "demo",
            "stage.test",
            600,
            now,
            platform.bundle().probe.as_ref(),
        )
        .unwrap();
    let recovery = Engine::new(roots.clone(), platform.bundle());
    let report = recovery.recover(now + 1000, 600).unwrap();
    assert!(report.recovered_operations.is_empty(), "{report:?}");
    let skip = report
        .skipped
        .iter()
        .find(|skip| skip.reason == "host_claim_held")
        .expect("host claim skip reported");
    assert_eq!(skip.stage, "*");
    assert_eq!(skip.holder.as_ref().unwrap()["op_id"], "live-op");
    let snapshot = platform.snapshot();
    assert!(snapshot.session_present);
    assert!(snapshot.viewer_connected);
    assert!(live_lease.exists());

    live_lease
        .release(&format!("demo:{op_id}"), "live-op")
        .unwrap();
    let report = recovery.recover(now + 1001, 600).unwrap();
    assert_eq!(report.recovered_operations.len(), 1);
    assert!(!platform.snapshot().session_present);
    assert!(!platform.snapshot().viewer_connected);
    let replay_mut = request("run-20261220T162102Z-b1b2c3d4", &loaded, plan, ModeId::Twin);
    let mut replay_mut = replay_mut;
    replay_mut.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "skip-key",
    ));
    assert!(recovery.run_test(&replay_mut).is_err());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn concurrent_recovery_is_serialized_by_claim_and_locks_with_single_winner() {
    let now = 1_790_005_300;
    let (root, roots, loaded, plan, _counter, platform) = crash_fixture("recover-concurrent", now);
    let run_id = "run-20261220T162200Z-a1b2c3d4";
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.phase.execute" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.run_test(&request(run_id, &loaded, plan, ModeId::Twin))
    }));
    assert!(crashed.is_err());
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let roots = roots.clone();
        let engine = Engine::new(roots, platform.bundle());
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            engine.recover(now + 1000, 600)
        }));
    }
    let reports: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap().unwrap())
        .collect();
    let total_recovered: usize = reports
        .iter()
        .map(|report| report.recovered_operations.len())
        .sum();
    assert_eq!(total_recovered, 1, "{reports:?}");
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    assert!(snapshot.baseline_restored);
    assert!(!roots.host_lease_path().exists());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn stale_or_missing_runtime_view_is_repaired_from_journal() {
    let (root, _project, loaded) = project_with(
        "stale-view",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let now = 1_790_005_400;
    let platform = FakePlatform::new(now);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let first = engine
        .run_test(&request(
            "run-20261220T162300Z-a1b2c3d4",
            &loaded,
            plan.clone(),
            ModeId::Twin,
        ))
        .unwrap();
    assert!(first.envelope.ok, "{:?}", first.envelope.errors);
    let journal = Journal::new(roots.journal_path());
    let expected = journal.replay_stage("demo", now).unwrap().unwrap();
    let store = stage_engine::state::RuntimeStore::new(roots.stage_runtime_path("demo").unwrap());
    let mut stale = store.load("demo", now).unwrap();
    stale.epoch = expected.epoch + 100;
    stale.state = stage_core::lifecycle::StageState::Ready;
    stale.active_op = Some(String::from("ghost-op"));
    stale.updated_at_unix = now + 50;
    store.save(&stale).unwrap();
    let report = engine.recover(now + 1000, 600).unwrap();
    assert!(report.recovered_operations.is_empty());
    let repaired = store.load("demo", now + 1000).unwrap();
    assert_eq!(repaired.state, expected.state);
    assert_eq!(repaired.epoch, expected.epoch);
    assert_eq!(repaired.active_op, expected.active_op);
    fs::remove_file(store.path()).unwrap();
    let second = engine
        .run_test(&request(
            "run-20261220T162301Z-b1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap();
    assert!(second.envelope.ok, "{:?}", second.envelope.errors);
    let repaired = store.load("demo", now + 1000).unwrap();
    assert_eq!(repaired.state, stage_core::lifecycle::StageState::Down);
    assert!(repaired.epoch > expected.epoch);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn replay_of_pending_uncommitted_outcome_reports_incomplete_without_rerun() {
    let now = 1_790_005_500;
    let (root, roots, loaded, plan, counter, platform) = crash_fixture("pending-replay", now);
    let run_id = "run-20261220T162400Z-a1b2c3d4";
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.outcome_pending" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
    let mut req = request(run_id, &loaded, plan.clone(), ModeId::Twin);
    req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "pending-key",
    ));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.run_test(&req)));
    assert!(crashed.is_err());
    let replay_engine = Engine::new(roots.clone(), platform.bundle());
    let mut replay_req = request("run-20261220T162401Z-b1b2c3d4", &loaded, plan, ModeId::Twin);
    replay_req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "pending-key",
    ));
    let error = replay_engine.run_test(&replay_req).unwrap_err();
    assert_eq!(error.code, stage_core::error::ErrorCode::DaemonStateStale);
    assert_eq!(error.details["status"], "incomplete");
    assert_eq!(error.details["recoverable"], true);
    assert_eq!(error.details["pending"], true);
    assert_eq!(counter_lines(&counter), 1);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn replay_repairs_missing_idempotency_view_and_verifies_sealed_bundle() {
    let (root, _project, loaded) = project_with(
        "replay-verify",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_005_600);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T162500Z-a1b2c3d4";
    let mut req = request(run_id, &loaded, plan.clone(), ModeId::Twin);
    req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "verify-key",
    ));
    let first = engine.run_test(&req).unwrap();
    assert!(first.envelope.ok, "{:?}", first.envelope.errors);
    let _ignored = fs::remove_file(roots.idempotency_path());
    let mut replay_req = request("run-20261220T162501Z-b1b2c3d4", &loaded, plan, ModeId::Twin);
    replay_req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "verify-key",
    ));
    let replay = engine.run_test(&replay_req).unwrap();
    assert_eq!(replay, first);
    let view: Value =
        serde_json::from_str(&fs::read_to_string(roots.idempotency_path()).unwrap()).unwrap();
    let records = view.as_object().expect("idempotency view object");
    assert!(!records.is_empty(), "{view}");
    assert!(
        records.values().any(|record| {
            record["scope"]["key"] == "verify-key" && record["scope"]["op"] == "tests.run"
        }),
        "{view}"
    );

    let bundle_path = first.bundle_path.clone().unwrap();
    let verdict_path = bundle_path.join("verdict.json");
    let mut permissions = fs::metadata(&bundle_path).unwrap().permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&bundle_path, permissions).unwrap();
    let mut verdict_permissions = fs::metadata(&verdict_path).unwrap().permissions();
    verdict_permissions.set_mode(0o600);
    fs::set_permissions(&verdict_path, verdict_permissions).unwrap();
    let original = fs::read(&verdict_path).unwrap();
    fs::write(&verdict_path, b"{\"tampered\":true}\n").unwrap();
    let error = engine.run_test(&replay_req).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HarnessEvidenceIntegrityFailed
    );
    assert_eq!(error.details["status"], "incomplete");
    assert_eq!(error.details["recoverable"], true);
    fs::write(&verdict_path, original).unwrap();
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn recovery_global_sweep_holds_host_claim_and_stage_locks() {
    use std::sync::Mutex;
    let now = 1_790_005_700;
    let (root, roots, loaded, plan, _counter, platform) = crash_fixture("recover-sweep-lock", now);
    let crash_hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.phase.execute" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(crash_hook);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.run_test(&request(
            "run-20261220T162600Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
    }));
    assert!(crashed.is_err());
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observed_hook = observed.clone();
    let hook_roots = roots.clone();
    let recovery_hook = Arc::new(
        move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "process_ledger.stop_live" {
                let claim = stage_engine::locks::HostLease::new(hook_roots.host_lease_path())
                    .claim_held()
                    .unwrap();
                let holder = stage_engine::locks::StageLock::new(&hook_roots.runtime_root, "demo")
                    .unwrap()
                    .holder()
                    .unwrap()
                    .map(|value| value.owner);
                observed_hook.lock().unwrap().push((claim, holder));
            }
        },
    );
    let recovery =
        Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(recovery_hook);
    let report = recovery.recover(now + 1000, 600).unwrap();
    assert_eq!(report.recovered_operations.len(), 1);
    let observed = observed.lock().unwrap();
    assert_eq!(observed.len(), 1, "sweep boundary was not observed");
    assert!(
        observed[0].0,
        "host claim was not held across recovery sweep"
    );
    assert!(
        observed[0]
            .1
            .as_deref()
            .is_some_and(|owner| owner.starts_with("recovery:")),
        "stage lock was not held across recovery sweep: {:?}",
        observed[0]
    );
    assert!(
        !stage_engine::locks::HostLease::new(roots.host_lease_path())
            .claim_held()
            .unwrap()
    );
    assert!(
        stage_engine::locks::StageLock::new(&roots.runtime_root, "demo")
            .unwrap()
            .holder()
            .unwrap()
            .is_none()
    );
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn writer_create_failure_appends_and_syncs_terminal_journal_outcome() {
    let (root, _project, loaded) = project_with(
        "writer-create-fail",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_005_800);
    let roots = EngineRoots::under(&root);
    let run_id = "run-20261220T162700Z-a1b2c3d4";
    create_private_dir_all(roots.evidence_root.join("staging").join(run_id));
    let engine = Engine::new(roots.clone(), platform.bundle());
    let mut req = request(run_id, &loaded, plan.clone(), ModeId::Twin);
    req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "writer-create-key",
    ));
    let error = engine.run_test(&req).unwrap_err();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HostEvidenceWriteFailed
    );
    let journal = Journal::new(roots.journal_path());
    let entries = journal.read_all().unwrap();
    assert!(entries.iter().any(|entry| matches!(
        entry.event,
        stage_engine::journal::JournalEvent::OpCompleted { .. }
    )));
    assert!(journal.pending_operations().unwrap().is_empty());
    assert!(!roots.host_lease_path().exists());
    let mut replay = request("run-20261220T162701Z-b1b2c3d4", &loaded, plan, ModeId::Twin);
    replay.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "writer-create-key",
    ));
    let replay_error = engine.run_test(&replay).unwrap_err();
    assert_eq!(replay_error.details["status"], "failed");
    assert_eq!(replay_error.details["recoverable"], false);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn fault_injection_primitives_observe_failure_and_recovery_boundaries() {
    use stage_testkit::FakeFaults;
    use std::sync::Mutex;
    let now = 1_790_005_900;
    // Failure path (failing test) still records terminal primitive boundaries.
    let (root, roots, loaded, plan, _counter, platform) = crash_fixture("fail-boundaries", now);
    write_script(
        &root.join("project"),
        "tests/smoke.sh",
        "#!/bin/sh\nexit 3\n",
    );
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(Arc::new(
        move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            rec.lock().unwrap().push(boundary.to_owned())
        },
    ));
    let outcome = engine
        .run_test(&request(
            "run-20261220T163000Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap();
    assert_eq!(outcome.verdict.result, RunResult::Fail);
    let observed = recorded.lock().unwrap().clone();
    for required in [
        "journal.append_synced.outcome_pending",
        "evidence.seal_published",
        "journal.append_synced.outcome_committed",
        "journal.append_synced.op_completed",
    ] {
        assert!(
            observed.iter().any(|item| item == required),
            "missing {required} in {observed:?}"
        );
    }
    stage_testkit::cleanup_temp_root(&root);

    // Cleanup failure path records terminal outcome boundaries too.
    let (root, _project, loaded) = project_with(
        "cleanup-boundaries",
        &simple_yaml(""),
        &[("tests/smoke.sh", SMOKE_PASS)],
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(now);
    platform.set_faults(FakeFaults {
        fail_helper_restore: true,
        ..FakeFaults::default()
    });
    let roots = EngineRoots::under(&root);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(Arc::new(
        move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            rec.lock().unwrap().push(boundary.to_owned())
        },
    ));
    let outcome = engine
        .run_test(&request(
            "run-20261220T163001Z-a1b2c3d4",
            &loaded,
            plan,
            ModeId::Twin,
        ))
        .unwrap();
    assert_eq!(outcome.envelope.exit_code(), 70);
    let observed = recorded.lock().unwrap().clone();
    assert!(observed
        .iter()
        .any(|item| item == "journal.append_synced.outcome_pending"));
    assert!(observed
        .iter()
        .any(|item| item == "journal.append_synced.outcome_committed"));
    stage_testkit::cleanup_temp_root(&root);

    // Crash during recovery: recover again after a second injected crash succeeds.
    let (root, roots, loaded, plan, _counter, platform) = crash_fixture("recover-crash", now);
    let first = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.phase.execute" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(first);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.run_test(&request(
            "run-20261220T163002Z-a1b2c3d4",
            &loaded,
            plan.clone(),
            ModeId::Twin,
        ))
    }));
    assert!(crashed.is_err());
    let recovery_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = recovery_calls.clone();
    let recovery_crash = Arc::new(
        move |_boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                stage_core::durable::inject_crash();
            }
        },
    );
    let recovering =
        Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(recovery_crash);
    let crashed_recovery = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        recovering.recover(now + 1000, 600)
    }));
    assert!(crashed_recovery.is_err());
    let report = Engine::new(roots.clone(), platform.bundle())
        .recover(now + 1001, 600)
        .unwrap();
    assert_eq!(report.recovered_operations.len(), 1);
    assert!(!platform.snapshot().session_present);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn recovery_of_sealed_pending_outcome_respects_cleanup_verification() {
    use stage_testkit::FakeFaults;
    let now = 1_790_006_000;
    for (name, fail_cleanup, expect_clean) in [
        ("pending-clean", false, true),
        ("pending-dirty", true, false),
    ] {
        let (root, _project, loaded) =
            project_with(name, &simple_yaml(""), &[("tests/smoke.sh", SMOKE_PASS)]);
        let plan = plan_for(&loaded, ModeId::Twin);
        let platform = FakePlatform::new(now);
        if fail_cleanup {
            platform.set_faults(FakeFaults {
                fail_helper_restore: true,
                ..FakeFaults::default()
            });
        }
        let roots = EngineRoots::under(&root);
        let hook = Arc::new(
            |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                if boundary == "evidence.seal_published" {
                    stage_core::durable::inject_crash();
                }
            },
        );
        let run_id = format!(
            "run-20261220T163100Z-a1b2c3d{}",
            if fail_cleanup { 5 } else { 4 }
        );
        let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
        let mut req = request(&run_id, &loaded, plan.clone(), ModeId::Twin);
        req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
            0,
            "tests.run",
            "sealed-pending-key",
        ));
        let crashed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.run_test(&req)));
        assert!(crashed.is_err(), "{name}");
        let report = Engine::new(roots.clone(), platform.bundle())
            .recover(now + 1000, 600)
            .unwrap();
        assert_eq!(report.recovered_operations.len(), 1, "{name}");
        let op = &report.recovered_operations[0];
        assert_eq!(op.cleanup_verified, expect_clean, "{name}: {op:?}");
        let marker = roots.pending_cleanup_path(&run_id).unwrap();
        if expect_clean {
            assert!(!roots.host_lease_path().exists(), "{name}");
            assert!(!marker.exists(), "{name}");
        } else {
            assert!(roots.host_lease_path().exists(), "{name}");
            assert!(marker.exists(), "{name}");
            assert_eq!(op.to_state, "failed");
        }
        let mut replay = request(&format!("{run_id}-replay"), &loaded, plan, ModeId::Twin);
        replay.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
            0,
            "tests.run",
            "sealed-pending-key",
        ));
        let outcome = Engine::new(roots.clone(), platform.bundle())
            .run_test(&replay)
            .unwrap();
        assert_eq!(outcome.run_id, run_id);
        if expect_clean {
            assert!(outcome.envelope.ok, "{name}: {:?}", outcome.envelope.errors);
        } else {
            assert!(!outcome.envelope.ok);
            assert_eq!(outcome.envelope.exit_code(), 70);
        }
        stage_testkit::cleanup_temp_root(&root);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MatrixFamily {
    RunRecovery,
    Lifecycle,
    MutationLedger,
    ApprovalsWal,
    EvidenceOps,
}

impl MatrixFamily {
    const ALL: [MatrixFamily; 5] = [
        MatrixFamily::RunRecovery,
        MatrixFamily::Lifecycle,
        MatrixFamily::MutationLedger,
        MatrixFamily::ApprovalsWal,
        MatrixFamily::EvidenceOps,
    ];

    fn name(self) -> &'static str {
        match self {
            MatrixFamily::RunRecovery => "run_recovery",
            MatrixFamily::Lifecycle => "lifecycle",
            MatrixFamily::MutationLedger => "mutation_ledger",
            MatrixFamily::ApprovalsWal => "approvals_wal",
            MatrixFamily::EvidenceOps => "evidence_ops",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MatrixScenario {
    Success,
    TestFail,
    CleanupFail,
    SealFail,
    WriterCreateFail,
    Replay,
    RecoveryNoOutcome,
    RecoveryPendingOutcome,
    RecoverySealedPending,
    CrashDuringRecovery,
    LifecycleUp,
    LifecycleDown,
    ViewerTaint,
    ViewerReattachTaint,
    MutationLedger,
    ApprovalsWal,
    EvidencePin,
    EvidencePrune,
    EvidenceExport,
    EvidenceImport,
    DoctorBundle,
    DaemonLogRotate,
    MetricsState,
}

impl MatrixScenario {
    const RUN_RECOVERY: [MatrixScenario; 10] = [
        MatrixScenario::Success,
        MatrixScenario::TestFail,
        MatrixScenario::CleanupFail,
        MatrixScenario::SealFail,
        MatrixScenario::WriterCreateFail,
        MatrixScenario::Replay,
        MatrixScenario::RecoveryNoOutcome,
        MatrixScenario::RecoveryPendingOutcome,
        MatrixScenario::RecoverySealedPending,
        MatrixScenario::CrashDuringRecovery,
    ];
    const EVIDENCE_OPS: [MatrixScenario; 7] = [
        MatrixScenario::EvidencePin,
        MatrixScenario::EvidencePrune,
        MatrixScenario::EvidenceExport,
        MatrixScenario::EvidenceImport,
        MatrixScenario::DoctorBundle,
        MatrixScenario::DaemonLogRotate,
        MatrixScenario::MetricsState,
    ];
    const ALL: [MatrixScenario; 23] = [
        MatrixScenario::Success,
        MatrixScenario::TestFail,
        MatrixScenario::CleanupFail,
        MatrixScenario::SealFail,
        MatrixScenario::WriterCreateFail,
        MatrixScenario::Replay,
        MatrixScenario::RecoveryNoOutcome,
        MatrixScenario::RecoveryPendingOutcome,
        MatrixScenario::RecoverySealedPending,
        MatrixScenario::CrashDuringRecovery,
        MatrixScenario::LifecycleUp,
        MatrixScenario::LifecycleDown,
        MatrixScenario::ViewerTaint,
        MatrixScenario::ViewerReattachTaint,
        MatrixScenario::MutationLedger,
        MatrixScenario::ApprovalsWal,
        MatrixScenario::EvidencePin,
        MatrixScenario::EvidencePrune,
        MatrixScenario::EvidenceExport,
        MatrixScenario::EvidenceImport,
        MatrixScenario::DoctorBundle,
        MatrixScenario::DaemonLogRotate,
        MatrixScenario::MetricsState,
    ];
    fn name(self) -> &'static str {
        match self {
            MatrixScenario::Success => "success",
            MatrixScenario::TestFail => "test_fail",
            MatrixScenario::CleanupFail => "cleanup_fail",
            MatrixScenario::SealFail => "seal_fail",
            MatrixScenario::WriterCreateFail => "writer_create_fail",
            MatrixScenario::Replay => "replay",
            MatrixScenario::RecoveryNoOutcome => "recovery_no_outcome",
            MatrixScenario::RecoveryPendingOutcome => "recovery_pending_outcome",
            MatrixScenario::RecoverySealedPending => "recovery_sealed_pending",
            MatrixScenario::CrashDuringRecovery => "crash_during_recovery",
            MatrixScenario::LifecycleUp => "lifecycle_up",
            MatrixScenario::LifecycleDown => "lifecycle_down",
            MatrixScenario::ViewerTaint => "viewer_taint",
            MatrixScenario::ViewerReattachTaint => "viewer_reattach_taint",
            MatrixScenario::MutationLedger => "mutation_ledger",
            MatrixScenario::ApprovalsWal => "approvals_wal",
            MatrixScenario::EvidencePin => "evidence_pin",
            MatrixScenario::EvidencePrune => "evidence_prune",
            MatrixScenario::EvidenceExport => "evidence_export",
            MatrixScenario::EvidenceImport => "evidence_import",
            MatrixScenario::DoctorBundle => "doctor_bundle",
            MatrixScenario::DaemonLogRotate => "daemon_log_rotate",
            MatrixScenario::MetricsState => "metrics_state",
        }
    }
    fn family(self) -> MatrixFamily {
        match self {
            MatrixScenario::LifecycleUp
            | MatrixScenario::LifecycleDown
            | MatrixScenario::ViewerTaint
            | MatrixScenario::ViewerReattachTaint => MatrixFamily::Lifecycle,
            MatrixScenario::MutationLedger => MatrixFamily::MutationLedger,
            MatrixScenario::ApprovalsWal => MatrixFamily::ApprovalsWal,
            MatrixScenario::EvidencePin
            | MatrixScenario::EvidencePrune
            | MatrixScenario::EvidenceExport
            | MatrixScenario::EvidenceImport
            | MatrixScenario::DoctorBundle
            | MatrixScenario::DaemonLogRotate
            | MatrixScenario::MetricsState => MatrixFamily::EvidenceOps,
            _ => MatrixFamily::RunRecovery,
        }
    }
    fn is_recovery(self) -> bool {
        matches!(
            self,
            MatrixScenario::RecoveryNoOutcome
                | MatrixScenario::RecoveryPendingOutcome
                | MatrixScenario::RecoverySealedPending
                | MatrixScenario::CrashDuringRecovery
        )
    }
}

struct MatrixFixture {
    root: PathBuf,
    roots: EngineRoots,
    loaded: LoadedStagefile,
    plan: stage_core::stagefile::Plan,
    platform: FakePlatform,
    run_id: String,
    _root_guard: stage_test_support::ShortTempRoot,
}

fn seed_matrix_bundle(roots: &EngineRoots, now: u64) -> String {
    use stage_core::error::{CleanupReport, CleanupStep, PartialState, ResidualState, RunContext};
    use stage_core::evidence_v2::{
        format_timestamp, ArtifactPrivacy, ArtifactWriteOptions, BackendIdentity, CleanupRecord,
        EvidenceFingerprint, FingerprintExtensions, Provenance, RunRecord, RunResult, RunState,
        Selection, Verdict,
    };
    use stage_core::mode::{
        BuiltinModeContract, EnvironmentMetadata, HostFacts, ModeContract, ModeId, SipPosture,
    };
    use stage_core::observe::{Observation, ObservationSource};
    let run_id = String::from("run-20261220T164100Z-a1b2c3d4");
    let contract = BuiltinModeContract::new(ModeId::Twin);
    let facts = HostFacts {
        sip_posture: Observation::observed(SipPosture::Full, ObservationSource::HostProbe, now),
        ..HostFacts::default()
    };
    let observation = contract.probe(&facts);
    let ctx = RunContext::new(&run_id, "stage.test");
    let environment = EnvironmentMetadata::for_run(&run_id, "en_US.UTF-8", "UTC", "US");
    let mode_metadata = contract.metadata(&ctx, &observation, &environment).unwrap();
    let selection = Selection {
        all: false,
        tests: vec![String::from("smoke")],
        plan_hash: Some(String::from("sha256:plan")),
        lockfile_sha256: None,
        profile: Some(String::from("default")),
    };
    let run = RunRecord::new(&run_id, "demo", "smoke", ModeId::Twin, now, selection)
        .with_state(RunState::Running);
    let writer = create_bundle_writer(
        &roots.evidence_root,
        &run_id,
        ModeId::Twin,
        &run,
        &Redactor::for_single_user("local-user", "/tmp/local-home").unwrap(),
    )
    .unwrap();
    let provenance = Provenance::new(
        &run_id,
        "0.1.0",
        "sha256:manifest",
        Some(String::from("sha256:plan")),
        Some(String::from("default")),
    );
    let fingerprint = EvidenceFingerprint::new(
        mode_metadata.clone(),
        FingerprintExtensions {
            backend: BackendIdentity {
                kind: String::from("fake"),
                version: Some(String::from("0.1.0")),
            },
            os: Observation::unprobed(),
            display_identity: Value::String(String::from("virtual")),
            host_key: Observation::unprobed(),
            sip: Observation::unprobed(),
        },
    );
    writer.write_provenance(&provenance).unwrap();
    writer.write_fingerprint(&fingerprint).unwrap();
    writer
        .write_text("logs/tests/smoke.stdout.log", "matrix canary line\n")
        .unwrap();
    let artifact = writer
        .add_artifact(
            Some("smoke"),
            Some(1),
            Some("reports/out.txt"),
            "out.txt",
            "text/plain",
            ArtifactPrivacy::Public,
            b"matrix artifact\n",
            ArtifactWriteOptions::default(),
        )
        .unwrap();
    let _ = artifact;
    let mut event = stage_core::evidence_v2::RunEvent::new(
        &run_id,
        "demo",
        ModeId::Twin,
        now,
        "run.started",
        stage_core::evidence_v2::EventCategoryV2::Run,
        "run started",
    );
    writer.append_event(&mut event).unwrap();
    let cleanup = CleanupReport::clean(vec![CleanupStep::ok("logout")], ResidualState::clean());
    let partial_state = PartialState::none();
    let mut verdict = Verdict::new(
        &run,
        RunResult::Pass,
        mode_metadata,
        cleanup.clone(),
        partial_state,
    );
    verdict.tests = vec![stage_core::evidence_v2::TestResult {
        test_id: String::from("smoke"),
        name: String::from("smoke"),
        adapter: String::from("shell"),
        status: stage_core::evidence_v2::TestStatus::Pass,
        exit_code: Some(0),
        signal: None,
        started_at: format_timestamp(now),
        ended_at: format_timestamp(now),
        duration_ms: 0,
        requirements: Vec::new(),
        capability_results: Vec::new(),
        attempts: vec![stage_core::evidence_v2::AttemptRecord {
            attempt: 1,
            status: stage_core::evidence_v2::TestStatus::Pass,
            exit_code: Some(0),
            signal: None,
            duration_ms: 0,
            timed_out: false,
            cancelled: false,
            artifact_ids: Vec::new(),
            errors: Vec::new(),
            log_refs: Vec::new(),
        }],
        flake: false,
        passed_after_retry: false,
        measurement_ids: Vec::new(),
        artifact_ids: Vec::new(),
        log_refs: Vec::new(),
        skipped_reason: None,
    }];
    verdict.summary = stage_core::evidence_v2::RunSummary::from_tests(&verdict.tests);
    writer
        .seal(
            &run,
            &verdict,
            &provenance,
            &fingerprint,
            &CleanupRecord::new(&run_id, cleanup),
        )
        .unwrap();
    run_id
}

fn matrix_fixture(scenario: MatrixScenario, now: u64, label: &str) -> MatrixFixture {
    matrix_fixture_tracked(scenario, now, label, None)
}

fn matrix_fixture_tracked(
    scenario: MatrixScenario,
    now: u64,
    _label: &str,
    tracker: Option<&Arc<std::sync::atomic::AtomicUsize>>,
) -> MatrixFixture {
    use stage_testkit::FakeFaults;
    let root_guard = match tracker {
        Some(tracker) => stage_test_support::short_temp_root_tracked(Arc::clone(tracker)).unwrap(),
        None => stage_test_support::short_temp_root().unwrap(),
    };
    let root = root_guard.path().to_path_buf();
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let loaded = load_project(&project, &simple_yaml(""));
    let script = if scenario == MatrixScenario::TestFail {
        "#!/bin/sh\nexit 3\n"
    } else {
        SMOKE_PASS
    };
    write_script(&project, "tests/smoke.sh", script);
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(now);
    if matches!(
        scenario,
        MatrixScenario::CleanupFail | MatrixScenario::CrashDuringRecovery
    ) {
        platform.set_faults(FakeFaults {
            fail_helper_restore: true,
            ..FakeFaults::default()
        });
    }
    let roots = EngineRoots::under(&root);
    let run_id = format!("run-20261220T1640{:02}Z-a1b2c3d4", scenario as u8);
    if scenario == MatrixScenario::SealFail {
        let collision = roots.evidence_root.join("runs/twin").join(&run_id);
        create_private_dir_all(collision.parent().unwrap());
        fs::write(collision, b"collision").unwrap();
    }
    if scenario == MatrixScenario::WriterCreateFail {
        create_private_dir_all(roots.evidence_root.join("staging").join(&run_id));
    }
    let fixture = MatrixFixture {
        root,
        roots,
        loaded,
        plan,
        platform,
        run_id,
        _root_guard: root_guard,
    };
    if matches!(scenario.family(), MatrixFamily::EvidenceOps) {
        let seeded = seed_matrix_bundle(&fixture.roots, now);
        if scenario == MatrixScenario::EvidenceImport {
            let options = stage_platform::evidence_archive::ExportOptions::default();
            let redactor =
                stage_core::redact::Redactor::for_single_user("local-user", "/tmp/local-home")
                    .unwrap();
            stage_platform::evidence_archive::write_export_file(
                &fixture.roots.evidence_root,
                &seeded,
                &fixture.roots.evidence_root.join("source-export.tar.gz"),
                &options,
                &redactor,
                now,
            )
            .unwrap();
        }
    }
    if scenario == MatrixScenario::Replay {
        let mut req = request(
            &fixture.run_id,
            &fixture.loaded,
            fixture.plan.clone(),
            ModeId::Twin,
        );
        req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
            0,
            "tests.run",
            "matrix-key",
        ));
        let outcome = Engine::new(fixture.roots.clone(), fixture.platform.bundle())
            .run_test(&req)
            .unwrap();
        assert!(
            outcome.envelope.ok,
            "replay setup failed: {:?}",
            outcome.envelope.errors
        );
    }
    if scenario.is_recovery() {
        let boundary = match scenario {
            MatrixScenario::RecoveryPendingOutcome => "journal.append_synced.outcome_pending",
            MatrixScenario::RecoverySealedPending => "evidence.seal_published",
            _ => "journal.append_synced.phase.execute",
        };
        let hook = Arc::new(
            move |observed: &str, _class: stage_core::durable::DurableWriteClass| {
                if observed == boundary {
                    stage_core::durable::inject_crash();
                }
            },
        );
        let engine = Engine::new(fixture.roots.clone(), fixture.platform.bundle())
            .with_durable_write_hook(hook);
        let mut req = request(
            &fixture.run_id,
            &fixture.loaded,
            fixture.plan.clone(),
            ModeId::Twin,
        );
        req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
            0,
            "tests.run",
            "matrix-key",
        ));
        let crashed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.run_test(&req)));
        assert!(
            crashed.is_err(),
            "recovery setup did not crash for {}",
            scenario.name()
        );
    }
    if matches!(
        scenario,
        MatrixScenario::LifecycleDown
            | MatrixScenario::ViewerTaint
            | MatrixScenario::ViewerReattachTaint
    ) {
        let request = matrix_lifecycle_request(&format!("{}-setup-up", fixture.run_id), "setup-up");
        let outcome = Engine::new(fixture.roots.clone(), fixture.platform.bundle())
            .lifecycle_up(&request)
            .unwrap();
        assert_eq!(
            outcome.state,
            stage_core::lifecycle::StageState::Ready,
            "lifecycle setup failed"
        );
    }
    if scenario == MatrixScenario::ViewerReattachTaint {
        fixture.platform.force_residual(false, false, true);
    }
    fixture
}

type MatrixHook = Arc<dyn Fn(&str, stage_core::durable::DurableWriteClass) + Send + Sync>;

#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "matrix result enum mirrors heterogeneous operation results for reporting"
)]
enum MatrixActionResult {
    Run(Result<stage_engine::engine::RunOutcome, stage_core::error::StageError>),
    Recover(Result<stage_engine::engine::RecoveryReport, stage_core::error::StageError>),
    Lifecycle(Result<stage_engine::engine::LifecycleOutcome, stage_core::error::StageError>),
    Capture(Result<(), stage_core::error::StageError>),
    Mutation(Result<(), stage_core::error::StageError>),
    Approvals(Result<(), stage_core::error::StageError>),
    Evidence(Result<Value, stage_core::error::StageError>),
}

fn matrix_lifecycle_request(
    op_id: &str,
    params_hash: &str,
) -> stage_engine::engine::LifecycleRequest {
    stage_engine::engine::LifecycleRequest {
        op_id: op_id.to_owned(),
        stage: String::from("demo"),
        mode: ModeId::Twin,
        owner: String::from("test-owner"),
        idempotency_scope: None,
        params_hash: params_hash.to_owned(),
        lease_ttl_secs: 60,
    }
}

fn matrix_mutation_scope() -> stage_core::api::IdempotencyScope {
    stage_core::api::IdempotencyScope::new(501, "tests.run", "matrix-ledger-key")
}

fn matrix_mutation_outcome() -> Value {
    serde_json::json!({"ok": false, "errors": [{"code": "daemon.state_stale"}]})
}

fn matrix_run_mutation(journal: &Journal) -> Result<(), stage_core::error::StageError> {
    let scope = matrix_mutation_scope();
    let outcome = matrix_mutation_outcome();
    match journal.mutation_begin(&scope, "mutation-hash", 100)? {
        stage_engine::journal::MutationBegin::Execute { .. } => {}
        stage_engine::journal::MutationBegin::Replay(stored) => {
            if stored != outcome {
                return Err(stage_core::error::StageError::new(
                    stage_core::error::ErrorCode::DaemonStateStale,
                    stage_core::error::Phase::Preflight,
                    "replayed mutation outcome does not match seeded outcome",
                ));
            }
        }
        stage_engine::journal::MutationBegin::Pending { .. } => {
            return Err(stage_core::error::StageError::new(
                stage_core::error::ErrorCode::DaemonStateStale,
                stage_core::error::Phase::Preflight,
                "pending mutation has no terminal outcome",
            ));
        }
    }
    journal.mutation_link_run(
        &scope,
        "run-mutation",
        Some("demo"),
        Some(ModeId::Twin),
        101,
    )?;
    journal.mutation_complete(&scope, outcome, 102)
}

fn matrix_approval_record(id: &str, status: &str) -> stage_platform::approvals::ApprovalRecord {
    stage_platform::approvals::ApprovalRecord {
        id: id.to_owned(),
        kind: String::from("root_action"),
        summary: format!("approval {id}"),
        stage: Some(String::from("demo")),
        mode: None,
        requester: String::from("test-owner"),
        status: status.to_owned(),
        created_at_unix: 100,
    }
}

fn matrix_run_approvals(fixture: &MatrixFixture) -> Result<(), stage_core::error::StageError> {
    let root = &fixture.roots.state_root;
    stage_platform::approvals::append_wal(root, &matrix_approval_record("apr-1", "pending"))?;
    stage_platform::approvals::publish_snapshot(
        root,
        &[matrix_approval_record("apr-1", "denied")],
    )?;
    stage_platform::approvals::compact_wal(root)?;
    stage_platform::approvals::append_wal(root, &matrix_approval_record("apr-2", "pending"))?;
    Ok(())
}

fn matrix_mutation_recover(
    fixture: &MatrixFixture,
    now: u64,
) -> Result<(), stage_core::error::StageError> {
    let journal = Journal::new(fixture.roots.journal_path());
    for item in journal.pending_mutations()? {
        journal.mutation_complete(&item.scope, matrix_mutation_outcome(), now)?;
    }
    Ok(())
}

fn matrix_run_evidence_op(
    scenario: MatrixScenario,
    fixture: &MatrixFixture,
    now: u64,
) -> Result<Value, stage_core::error::StageError> {
    let root = &fixture.roots.evidence_root;
    match scenario {
        MatrixScenario::EvidencePin => stage_platform::evidence_ops::pin_evidence(
            root,
            "run-20261220T164100Z-a1b2c3d4",
            "matrix pin",
            None,
            now,
        ),
        MatrixScenario::EvidencePrune => {
            let options = stage_platform::evidence_ops::PruneOptions {
                kind: Some(String::from("twin")),
                keep_completed: Some(0),
                keep_failed: Some(0),
                max_age_secs: None,
                max_bytes: None,
                dry_run: false,
                force: false,
            };
            stage_platform::evidence_ops::prune_evidence(root, &options, now)
        }
        MatrixScenario::EvidenceExport => {
            let options = stage_platform::evidence_archive::ExportOptions::default();
            let redactor =
                stage_core::redact::Redactor::for_single_user("local-user", "/tmp/local-home")
                    .unwrap();
            stage_platform::evidence_archive::write_export_file(
                root,
                "run-20261220T164100Z-a1b2c3d4",
                &root.join("export.stage-export.tar.gz"),
                &options,
                &redactor,
                now,
            )
        }
        MatrixScenario::EvidenceImport => {
            let redactor =
                stage_core::redact::Redactor::for_single_user("local-user", "/tmp/local-home")
                    .unwrap();
            stage_platform::evidence_archive::import_evidence_archive(
                root,
                &root.join("source-export.tar.gz"),
                &redactor,
                now,
            )
        }
        MatrixScenario::DoctorBundle => {
            let log = stage_platform::daemon_log::DaemonLog::new(
                &fixture.roots.state_root,
                1024,
                2,
                redactor_fixture(),
            );
            log.record(
                now,
                "info",
                "doctor",
                "doctor.bundle",
                None,
                None,
                None,
                "bundle",
            )?;
            let report = serde_json::json!({"schema_version": 2, "kind": "doctor", "checks": []});
            let redactor =
                stage_core::redact::Redactor::for_single_user("local-user", "/tmp/local-home")
                    .unwrap();
            let (entries, _) = stage_platform::evidence_ops::doctor_bundle_entries(
                &report,
                &redactor,
                now,
                log.tail(5)?,
            )?;
            let bytes = stage_platform::evidence_archive::write_diagnostic_archive(
                &root.join("doctor.stage-diag.tar.gz"),
                entries,
            )?;
            let pruned = stage_platform::evidence_ops::prune_doctor_bundles(root, 10)?;
            Ok(serde_json::json!({"bytes": bytes, "pruned": pruned}))
        }
        MatrixScenario::DaemonLogRotate => {
            let log = stage_platform::daemon_log::DaemonLog::new(
                &fixture.roots.state_root,
                80,
                2,
                redactor_fixture(),
            );
            for index in 0..6 {
                log.record(
                    now + index,
                    "info",
                    "daemon",
                    "matrix.log",
                    None,
                    None,
                    None,
                    &format!("matrix log line {index} with padding xxxxxxxxxxxxxxxxxxxx"),
                )?;
            }
            Ok(serde_json::json!({"lines": log.tail(20)?.len()}))
        }
        MatrixScenario::MetricsState => {
            let path = fixture.roots.state_root.join("metrics-state.json");
            let payload = serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": 1,
                "restart_count": 1,
                "counters": [],
            }))
            .unwrap_or_default();
            let result =
                stage_platform::store::write_derived_view(&path, payload.as_bytes(), 0o600);
            stage_core::durable::handle_derived_view_failure("matrix.metrics_state", result);
            Ok(serde_json::json!({"written": true}))
        }
        _ => Ok(Value::Null),
    }
}

fn matrix_action_result(
    scenario: MatrixScenario,
    fixture: &MatrixFixture,
    now: u64,
    hook: Option<MatrixHook>,
) -> MatrixActionResult {
    match scenario {
        MatrixScenario::LifecycleUp | MatrixScenario::LifecycleDown => {
            let engine = Engine::new(fixture.roots.clone(), fixture.platform.bundle());
            let request = matrix_lifecycle_request(
                &fixture.run_id,
                if scenario == MatrixScenario::LifecycleUp {
                    "lifecycle-up-hash"
                } else {
                    "lifecycle-down-hash"
                },
            );
            let run = || {
                if scenario == MatrixScenario::LifecycleUp {
                    engine.lifecycle_up(&request)
                } else {
                    engine.lifecycle_down(&request)
                }
            };
            let result = match hook {
                Some(hook) => stage_core::durable::with_observer(Some(hook), run),
                None => run(),
            };
            MatrixActionResult::Lifecycle(result)
        }
        MatrixScenario::ViewerTaint => {
            fixture.platform.set_faults(stage_testkit::FakeFaults {
                fail_viewer_capture: true,
                ..stage_testkit::FakeFaults::default()
            });
            let engine = Engine::new(fixture.roots.clone(), fixture.platform.bundle());
            let run = || engine.capture_viewer("demo", "screenshot").map(|_| ());
            let result = match hook {
                Some(hook) => stage_core::durable::with_observer(Some(hook), run),
                None => run(),
            };
            MatrixActionResult::Capture(result)
        }
        MatrixScenario::ViewerReattachTaint => {
            let mut engine = Engine::new(fixture.roots.clone(), fixture.platform.bundle());
            if let Some(hook) = hook {
                engine = engine.with_durable_write_hook(hook);
            }
            MatrixActionResult::Recover(engine.recover(now + 1000, 600))
        }
        MatrixScenario::MutationLedger => {
            let journal = Journal::new(fixture.roots.journal_path());
            let run = || matrix_run_mutation(&journal);
            let result = match hook {
                Some(hook) => stage_core::durable::with_observer(Some(hook), run),
                None => run(),
            };
            MatrixActionResult::Mutation(result)
        }
        MatrixScenario::ApprovalsWal => {
            let run = || matrix_run_approvals(fixture);
            let result = match hook {
                Some(hook) => stage_core::durable::with_observer(Some(hook), run),
                None => run(),
            };
            MatrixActionResult::Approvals(result)
        }
        MatrixScenario::EvidencePin
        | MatrixScenario::EvidencePrune
        | MatrixScenario::EvidenceExport
        | MatrixScenario::EvidenceImport
        | MatrixScenario::DoctorBundle
        | MatrixScenario::DaemonLogRotate
        | MatrixScenario::MetricsState => {
            let run = || matrix_run_evidence_op(scenario, fixture, now);
            let result = match hook {
                Some(hook) => stage_core::durable::with_observer(Some(hook), run),
                None => run(),
            };
            MatrixActionResult::Evidence(result)
        }
        _ => {
            let mut engine = Engine::new(fixture.roots.clone(), fixture.platform.bundle());
            if let Some(hook) = hook {
                engine = engine.with_durable_write_hook(hook);
            }
            if scenario.is_recovery() {
                return MatrixActionResult::Recover(engine.recover(now + 1000, 600));
            }
            let mut req = request(
                &fixture.run_id,
                &fixture.loaded,
                fixture.plan.clone(),
                ModeId::Twin,
            );
            req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
                0,
                "tests.run",
                "matrix-key",
            ));
            MatrixActionResult::Run(engine.run_test(&req))
        }
    }
}

fn matrix_action(
    scenario: MatrixScenario,
    fixture: &MatrixFixture,
    now: u64,
    hook: Option<MatrixHook>,
) {
    let _ignored = matrix_action_result(scenario, fixture, now, hook);
}

fn matrix_replay(
    fixture: &MatrixFixture,
) -> Result<stage_engine::engine::RunOutcome, stage_core::error::StageError> {
    let mut req = request(
        &format!("{}-replay", fixture.run_id),
        &fixture.loaded,
        fixture.plan.clone(),
        ModeId::Twin,
    );
    req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
        0,
        "tests.run",
        "matrix-key",
    ));
    Engine::new(fixture.roots.clone(), fixture.platform.bundle()).run_test(&req)
}

fn matrix_cleanup(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fn make_writable(path: &Path) {
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return;
        };
        if metadata.is_dir() {
            let _ignored = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    make_writable(&entry.path());
                }
            }
        } else if metadata.is_file() {
            let _ignored = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    make_writable(root);
    stage_testkit::cleanup_temp_root(root);
}

#[test]
fn generated_crash_matrix_covers_every_observed_boundary() {
    use std::sync::Mutex;
    let now = 1_790_006_100;
    let started = std::time::Instant::now();
    let mut total_boundaries = 0usize;
    for scenario in MatrixScenario::RUN_RECOVERY {
        let fixture = matrix_fixture(scenario, now, "observe");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec = recorded.clone();
        matrix_action(
            scenario,
            &fixture,
            now,
            Some(Arc::new(
                move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                    rec.lock().unwrap().push(boundary.to_owned());
                },
            )),
        );
        let boundaries = recorded.lock().unwrap().clone();
        assert!(
            !boundaries.is_empty(),
            "scenario {} observed no boundaries",
            scenario.name()
        );
        total_boundaries += boundaries.len();
        matrix_cleanup(&fixture.root);

        for (index, boundary) in boundaries.iter().enumerate() {
            let fixture = matrix_fixture(scenario, now, &format!("crash-{index}"));
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let hook_calls = calls.clone();
            let target = index;
            let hook = Arc::new(
                move |_boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                    if hook_calls.fetch_add(1, Ordering::SeqCst) == target {
                        stage_core::durable::inject_crash();
                    }
                },
            );
            let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                matrix_action(scenario, &fixture, now, Some(hook));
            }));
            assert!(
                crashed.is_err(),
                "scenario {} boundary {index} ({boundary}) did not crash",
                scenario.name()
            );
            let recovery_engine = Engine::new(fixture.roots.clone(), fixture.platform.bundle());
            let report = recovery_engine
                .recover(now + 1000, 600)
                .unwrap_or_else(|err| {
                    panic!(
                        "scenario {} boundary {boundary}: recovery failed: {err:?}",
                        scenario.name()
                    )
                });
            let journal_after_first = Journal::new(fixture.roots.journal_path())
                .read_all()
                .unwrap();
            let lease_after_first = fixture.roots.host_lease_path().exists();
            let marker_after_first = fixture
                .roots
                .pending_cleanup_path(&fixture.run_id)
                .unwrap()
                .exists();
            let runtime_path = fixture.roots.stage_runtime_path("demo").unwrap();
            let runtime_after_first = stage_engine::state::RuntimeStore::new(runtime_path.clone())
                .load("demo", now + 1000)
                .unwrap();
            let report2 = recovery_engine.recover(now + 1001, 600).unwrap();
            let report3 = recovery_engine.recover(now + 1002, 600).unwrap();
            assert_eq!(
                report2,
                report3,
                "scenario {} boundary {boundary}: recovery report not idempotent",
                scenario.name()
            );
            assert_eq!(
                Journal::new(fixture.roots.journal_path())
                    .read_all()
                    .unwrap(),
                journal_after_first,
                "scenario {} boundary {boundary}: journal changed on repeated recovery",
                scenario.name()
            );
            assert_eq!(
                fixture.roots.host_lease_path().exists(),
                lease_after_first,
                "scenario {} boundary {boundary}: lease changed on repeated recovery",
                scenario.name()
            );
            assert_eq!(
                fixture
                    .roots
                    .pending_cleanup_path(&fixture.run_id)
                    .unwrap()
                    .exists(),
                marker_after_first,
                "scenario {} boundary {boundary}: marker changed on repeated recovery",
                scenario.name()
            );
            assert_eq!(
                stage_engine::state::RuntimeStore::new(runtime_path)
                    .load("demo", now + 1000)
                    .unwrap(),
                runtime_after_first,
                "scenario {} boundary {boundary}: runtime changed on repeated recovery",
                scenario.name()
            );
            let replay = matrix_replay(&fixture);
            let journal = Journal::new(fixture.roots.journal_path());
            let entries = journal.read_all().unwrap();
            let mut ops = std::collections::BTreeSet::new();
            for entry in &entries {
                if matches!(
                    entry.event,
                    stage_engine::journal::JournalEvent::OpCreated { .. }
                ) {
                    ops.insert(entry.op_id.clone());
                }
            }
            assert!(
                !ops.is_empty(),
                "scenario {} boundary {boundary}: no op created",
                scenario.name()
            );
            for op_id in &ops {
                let terminal = entries
                    .iter()
                    .filter(|entry| {
                        entry.op_id == *op_id
                            && matches!(
                                entry.event,
                                stage_engine::journal::JournalEvent::OutcomeCommitted { .. }
                                    | stage_engine::journal::JournalEvent::OutcomeFailed { .. }
                            )
                    })
                    .count();
                let completed = entries
                    .iter()
                    .filter(|entry| {
                        entry.op_id == *op_id
                            && matches!(
                                entry.event,
                                stage_engine::journal::JournalEvent::OpCompleted { .. }
                            )
                    })
                    .count();
                assert_eq!(
                    terminal,
                    1,
                    "scenario {} boundary {boundary}: terminal outcomes {terminal}",
                    scenario.name()
                );
                assert_eq!(
                    completed,
                    1,
                    "scenario {} boundary {boundary}: op completed {completed}",
                    scenario.name()
                );
            }
            if let Err(err) = &replay {
                assert_ne!(
                    err.details["recoverable"],
                    Value::Bool(true),
                    "scenario {} boundary {boundary}: permanent recoverable error {err:?}",
                    scenario.name()
                );
            }
            let cleanup_verified = match &replay {
                Ok(outcome) => outcome.cleanup.effective_verified(),
                Err(_) => {
                    let verdict = entries.iter().rev().find_map(|entry| {
                        if entry.op_id != format!("{}:stage.test", fixture.run_id) {
                            return None;
                        }
                        match &entry.event {
                            stage_engine::journal::JournalEvent::OutcomeCommitted {
                                cleanup,
                                ..
                            }
                            | stage_engine::journal::JournalEvent::OutcomeFailed {
                                cleanup, ..
                            } => Some(cleanup.clone()),
                            _ => None,
                        }
                    });
                    verdict
                        .map(|value| value.verified_clean())
                        .unwrap_or_else(|| {
                            report
                                .recovered_operations
                                .iter()
                                .find(|op| op.run_id == fixture.run_id)
                                .map(|op| op.cleanup_verified)
                                .unwrap_or(true)
                        })
                }
            };
            assert_eq!(
                fixture.roots.host_lease_path().exists(),
                !cleanup_verified,
                "scenario {} boundary {boundary}: lease/cleanup mismatch",
                scenario.name()
            );
            let marker_run_id = match &replay {
                Ok(outcome) => outcome.run_id.clone(),
                Err(_) => fixture.run_id.clone(),
            };
            assert_eq!(
                fixture
                    .roots
                    .pending_cleanup_path(&marker_run_id)
                    .unwrap()
                    .exists(),
                !cleanup_verified,
                "scenario {} boundary {boundary}: marker/cleanup mismatch for {marker_run_id}",
                scenario.name()
            );
            if !cleanup_verified {
                let final_runtime = stage_engine::state::RuntimeStore::new(
                    fixture.roots.stage_runtime_path("demo").unwrap(),
                )
                .load("demo", now + 1000)
                .unwrap();
                assert_eq!(
                    final_runtime.state,
                    stage_core::lifecycle::StageState::Failed,
                    "scenario {} boundary {boundary}: unverified cleanup must end failed",
                    scenario.name()
                );
            }
            for summary in
                stage_core::evidence_v2::list_bundles(&fixture.roots.evidence_root).unwrap()
            {
                assert!(
                    summary.error.is_none() && verify_bundle(&summary.path).is_ok(),
                    "scenario {} boundary {boundary}: unverified bundle",
                    scenario.name()
                );
                let events = fs::read_to_string(summary.path.join("events.ndjson")).unwrap();
                let finalized = events
                    .lines()
                    .filter(|line| {
                        serde_json::from_str::<Value>(line)
                            .map(|value| value["type"] == "run.finalized")
                            .unwrap_or(false)
                    })
                    .count();
                assert!(
                    finalized <= 1,
                    "scenario {} boundary {boundary}: run.finalized {finalized}",
                    scenario.name()
                );
            }
            if let Ok(outcome) = &replay {
                if let Some(path) = &outcome.bundle_path {
                    let verified = verify_bundle(path).unwrap();
                    assert_eq!(verified.verdict.rc, outcome.verdict.rc);
                } else if outcome.envelope.ok {
                    panic!(
                        "scenario {} boundary {boundary}: committed success without bundle",
                        scenario.name()
                    );
                }
            }
            matrix_cleanup(&fixture.root);
        }
    }
    eprintln!(
        "crash matrix: scenarios={} boundaries={} runtime={:?}",
        MatrixScenario::RUN_RECOVERY.len(),
        total_boundaries,
        started.elapsed()
    );
}

#[test]
fn generated_crash_matrix_covers_evidence_ops_boundaries() {
    use std::sync::Mutex;
    let now = 1_790_006_100;
    let started = std::time::Instant::now();
    let mut total_boundaries = 0usize;
    for scenario in MatrixScenario::EVIDENCE_OPS {
        let fixture = matrix_fixture(scenario, now, "evidence-observe");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec = recorded.clone();
        matrix_action(
            scenario,
            &fixture,
            now,
            Some(Arc::new(
                move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                    rec.lock().unwrap().push(boundary.to_owned());
                },
            )),
        );
        let boundaries = recorded.lock().unwrap().clone();
        assert!(
            !boundaries.is_empty(),
            "evidence scenario {} observed no boundaries",
            scenario.name()
        );
        total_boundaries += boundaries.len();
        matrix_cleanup(&fixture.root);
        for (index, boundary) in boundaries.iter().enumerate() {
            let fixture = matrix_fixture(scenario, now, &format!("evidence-crash-{index}"));
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let hook_calls = calls.clone();
            let target = index;
            let hook = Arc::new(
                move |_boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                    if hook_calls.fetch_add(1, Ordering::SeqCst) == target {
                        stage_core::durable::inject_crash();
                    }
                },
            );
            let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                matrix_action(scenario, &fixture, now, Some(hook));
            }));
            assert!(
                crashed.is_err(),
                "evidence scenario {} boundary {index} ({boundary}) did not crash",
                scenario.name()
            );
            let retried = matrix_run_evidence_op(scenario, &fixture, now);
            if retried.is_err() {
                use std::os::unix::fs::PermissionsExt;
                let mut debug = String::new();
                for rel in [
                    "",
                    ".trash",
                    "runs",
                    "runs/twin",
                    "runs/twin/run-20261220T164100Z-a1b2c3d4",
                ] {
                    let path = fixture.roots.evidence_root.join(rel);
                    if let Ok(meta) = fs::metadata(&path) {
                        debug.push_str(&format!("{rel}: {:o}\n", meta.permissions().mode()));
                    }
                }
                panic!(
                    "evidence scenario {} boundary {index} ({boundary}) retry failed: {retried:?}\n{debug}",
                    scenario.name()
                );
            }
            let again = matrix_run_evidence_op(scenario, &fixture, now);
            assert!(
                again.is_ok(),
                "evidence scenario {} boundary {index} ({boundary}) second retry failed: {again:?}",
                scenario.name()
            );
            // Crash cleanup must not leave temp files in the evidence root.
            if let Some(leftover) = walk_temp_files(&fixture.roots.evidence_root)
                .into_iter()
                .next()
            {
                panic!(
                    "evidence scenario {} boundary {index} ({boundary}) left temp file {leftover}",
                    scenario.name()
                );
            }
            matrix_cleanup(&fixture.root);
        }
    }
    eprintln!(
        "evidence crash matrix: scenarios={} boundaries={} runtime={:?}",
        MatrixScenario::EVIDENCE_OPS.len(),
        total_boundaries,
        started.elapsed()
    );
}

fn walk_temp_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                stack.push(path);
            } else if name.contains(".tmp-") {
                out.push(path.to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    out
}

fn matrix_normalize(fixture: &MatrixFixture, text: &str) -> String {
    let root = fixture.root.to_string_lossy();
    text.replace(&*root, "<ROOT>")
}

fn matrix_scrub_volatile(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if let Some(slot) = map.get_mut("duration_ms") {
                *slot = serde_json::json!(0);
            }
            if map
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| name.ends_with("_ms"))
                && map.contains_key("measurement_id")
            {
                map.insert(String::from("value"), serde_json::json!(0));
            }
            if map.contains_key("path") && map.contains_key("bytes") && map.contains_key("sha256") {
                map.insert(String::from("sha256"), serde_json::json!("<scrubbed>"));
                map.insert(String::from("bytes"), serde_json::json!(0));
            }
            for item in map.values_mut() {
                matrix_scrub_volatile(item);
            }
        }
        Value::Array(items) => {
            for item in items {
                matrix_scrub_volatile(item);
            }
        }
        _ => {}
    }
}

fn matrix_scrub_text(text: &str) -> String {
    if let Ok(mut value) = serde_json::from_str::<Value>(text) {
        matrix_scrub_volatile(&mut value);
        return serde_json::to_string(&value).unwrap_or_else(|_| text.to_owned());
    }
    if text.lines().count() > 1 {
        let mut lines = Vec::new();
        for line in text.lines() {
            if let Ok(mut value) = serde_json::from_str::<Value>(line) {
                matrix_scrub_volatile(&mut value);
                lines.push(serde_json::to_string(&value).unwrap_or_else(|_| line.to_owned()));
            } else {
                lines.push(line.to_owned());
            }
        }
        let mut out = lines.join("\n");
        if text.ends_with('\n') {
            out.push('\n');
        }
        return out;
    }
    text.to_owned()
}

fn matrix_diff_summary(write: &str, crash: &str) -> String {
    let (Ok(write_value), Ok(crash_value)) = (
        serde_json::from_str::<Value>(write),
        serde_json::from_str::<Value>(crash),
    ) else {
        return String::from("state is not valid JSON");
    };
    fn truncate(value: &Value) -> String {
        let text = serde_json::to_string(value).unwrap_or_default();
        if text.chars().count() > 240 {
            format!("{}...", text.chars().take(240).collect::<String>())
        } else {
            text
        }
    }
    fn find(a: &Value, b: &Value, path: &str, out: &mut Vec<String>) {
        if out.len() >= 4 {
            return;
        }
        match (a, b) {
            (Value::Object(left), Value::Object(right)) => {
                let mut keys: Vec<&String> = left.keys().chain(right.keys()).collect();
                keys.sort();
                keys.dedup();
                for key in keys {
                    let next = format!("{path}.{key}");
                    match (left.get(key), right.get(key)) {
                        (Some(x), Some(y)) => find(x, y, &next, out),
                        (Some(x), None) => {
                            out.push(format!("{next}: write={} crash=<missing>", truncate(x)));
                        }
                        (None, Some(y)) => {
                            out.push(format!("{next}: write=<missing> crash={}", truncate(y)));
                        }
                        (None, None) => {}
                    }
                    if out.len() >= 4 {
                        return;
                    }
                }
            }
            (Value::Array(left), Value::Array(right)) => {
                if left.len() != right.len() {
                    out.push(format!(
                        "{path}: write length {} crash length {}",
                        left.len(),
                        right.len()
                    ));
                    // still compare shared prefix for context
                }
                for (index, (x, y)) in left.iter().zip(right.iter()).enumerate() {
                    find(x, y, &format!("{path}[{index}]"), out);
                    if out.len() >= 4 {
                        return;
                    }
                }
            }
            _ => {
                if a != b {
                    out.push(format!(
                        "{path}: write={} crash={}",
                        truncate(a),
                        truncate(b)
                    ));
                }
            }
        }
    }
    let mut out = Vec::new();
    find(&write_value, &crash_value, "$", &mut out);
    if out.is_empty() {
        String::from("states are equal after parsing")
    } else {
        out.join(" | ")
    }
}

fn matrix_tree_snapshot(fixture: &MatrixFixture, root: &Path) -> Value {
    fn walk(
        fixture: &MatrixFixture,
        root: &Path,
        path: &Path,
        out: &mut serde_json::Map<String, Value>,
    ) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if meta.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(path)
                .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
                .unwrap_or_default();
            entries.sort();
            for entry in entries {
                walk(fixture, root, &entry, out);
            }
        } else if meta.is_file() {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .into_owned();
            if relative.starts_with("pending-cleanup/") {
                return;
            }
            let bytes = fs::read(path).unwrap_or_default();
            let value = match String::from_utf8(bytes) {
                Ok(text) => {
                    let normalized = matrix_normalize(fixture, &text);
                    let scrubbed = if relative.ends_with(".json")
                        || relative.ends_with(".ndjson")
                        || relative.ends_with(".jsonl")
                    {
                        matrix_scrub_text(&normalized)
                    } else {
                        normalized
                    };
                    Value::String(scrubbed)
                }
                Err(error) => {
                    let bytes = error.into_bytes();
                    Value::String(format!(
                        "bytes:{}:{}",
                        bytes.len(),
                        stage_core::evidence_v2::sha256_hex(&bytes)
                    ))
                }
            };
            out.insert(relative, value);
        }
    }
    let mut out = serde_json::Map::new();
    if root.exists() {
        walk(fixture, root, root, &mut out);
    }
    Value::Object(out)
}

fn matrix_host_holder(fixture: &MatrixFixture) -> Value {
    let path = fixture.roots.host_lease_path();
    match fs::read_to_string(&path) {
        Ok(text) if !text.trim().is_empty() => serde_json::json!({
            "present": true,
            "holder": matrix_normalize(fixture, &text),
        }),
        Ok(_) => serde_json::json!({"present": false, "empty_file": true}),
        Err(_) => serde_json::json!({"present": false}),
    }
}

fn matrix_snapshot_value(fixture: &MatrixFixture, now: u64) -> Value {
    let journal = Journal::new(fixture.roots.journal_path());
    let entries = journal.read_all().unwrap_or_default();
    let pending_operations = journal.pending_operations().unwrap_or_default();
    let pending_mutations = journal.pending_mutations().unwrap_or_default();
    let runtime =
        stage_engine::state::RuntimeStore::new(fixture.roots.stage_runtime_path("demo").unwrap())
            .load("demo", now + 1000)
            .ok()
            .and_then(|value| serde_json::to_value(&value).ok());
    let idempotency = fs::read_to_string(fixture.roots.idempotency_path())
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok());
    let approvals = stage_platform::approvals::load_approvals(&fixture.roots.state_root)
        .ok()
        .and_then(|records| serde_json::to_value(records).ok());
    let marker_path = fixture.roots.pending_cleanup_path(&fixture.run_id).ok();
    let marker = marker_path.as_ref().and_then(|path| {
        fs::read_to_string(path).ok().map(|text| {
            let text = matrix_normalize(fixture, &text);
            if let Ok(mut value) = serde_json::from_str::<Value>(&text) {
                if let Some(object) = value.as_object_mut() {
                    object.remove("created_at");
                    if let Some(Value::Array(errors)) = object.get_mut("errors") {
                        for error in errors {
                            if let Some(error) = error.as_object_mut() {
                                error.remove("message");
                            }
                        }
                    }
                    if let Some(partial_state) = object
                        .get_mut("partial_state")
                        .and_then(Value::as_object_mut)
                    {
                        partial_state.remove("summary");
                        partial_state.remove("recovery");
                    }
                }
                value
            } else {
                Value::String(text)
            }
        })
    });
    let approvals_store = fs::read_to_string(stage_platform::approvals::approvals_path(
        &fixture.roots.state_root,
    ))
    .ok()
    .map(|text| matrix_normalize(fixture, &text));
    let approvals_wal = fs::read_to_string(stage_platform::approvals::approvals_wal_path(
        &fixture.roots.state_root,
    ))
    .ok()
    .map(|text| matrix_normalize(fixture, &text));
    let mut snapshot = serde_json::json!({
        "journal": serde_json::to_value(&entries).unwrap_or(Value::Null),
        "pending_operation_count": pending_operations.len(),
        "pending_operations": matrix_normalize(fixture, &format!("{pending_operations:?}")),
        "pending_mutations": serde_json::to_value(&pending_mutations).unwrap_or(Value::Null),
        "runtime": runtime,
        "idempotency_view": idempotency,
        "approvals": approvals,
        "approvals_store": approvals_store,
        "approvals_wal": approvals_wal,
        "host_lease_exists": fixture.roots.host_lease_path().exists(),
        "host_holder": matrix_host_holder(fixture),
        "pending_cleanup_exists": marker_path.as_ref().is_some_and(|path| path.exists()),
        "pending_cleanup": marker,
        "evidence_files": matrix_tree_snapshot(fixture, &fixture.roots.evidence_root),
        "state_files": {
            "logs": matrix_tree_snapshot(fixture, &fixture.roots.state_root.join("logs")),
            "metrics_state": fs::read_to_string(fixture.roots.state_root.join("metrics-state.json"))
                .ok()
                .map(|text| matrix_normalize(fixture, &text)),
            "health": fs::read_to_string(fixture.roots.state_root.join("health.json"))
                .ok()
                .map(|text| matrix_normalize(fixture, &text)),
        },
    });
    matrix_scrub_volatile(&mut snapshot);
    snapshot
}

fn matrix_state_snapshot(
    fixture: &MatrixFixture,
    report: &stage_engine::engine::RecoveryReport,
    now: u64,
) -> String {
    let mut view = serde_json::json!({
        "report": serde_json::to_value(report).unwrap_or(Value::Null),
        "state": matrix_snapshot_value(fixture, now),
    });
    matrix_scrub_volatile(&mut view);
    matrix_normalize(fixture, &serde_json::to_string(&view).unwrap_or_default())
}

/// `write` equals `crash` except that the one bundle the crash left published is absent.
fn matrix_assert_import_seal_rolled_back(write_state: &str, crash_state: &str) {
    let mut write: Value = serde_json::from_str(write_state).unwrap();
    let mut crash: Value = serde_json::from_str(crash_state).unwrap();
    let write_files = write["evidence_files"].as_object().unwrap().clone();
    let crash_files = crash["evidence_files"].as_object().unwrap().clone();
    let mut prefixes = std::collections::BTreeSet::new();
    for (path, value) in &crash_files {
        match write_files.get(path) {
            Some(written) => assert_eq!(written, value, "evidence file {path} differs"),
            None => {
                let parts: Vec<&str> = path.split('/').collect();
                assert!(
                    parts.len() > 3 && parts[0] == "runs",
                    "only a published bundle may be missing after rollback: {path}"
                );
                prefixes.insert(parts[..3].join("/"));
            }
        }
    }
    assert_eq!(
        prefixes.len(),
        1,
        "exactly one published bundle must be rolled back: {prefixes:?}"
    );
    for path in write_files.keys() {
        assert!(
            crash_files.contains_key(path),
            "write-only evidence file {path}"
        );
    }
    write["evidence_files"] = Value::Null;
    crash["evidence_files"] = Value::Null;
    assert_eq!(write, crash, "state outside evidence_files differs");
}

fn matrix_recovered_semantic_state(fixture: &MatrixFixture, now: u64) -> String {
    matrix_normalize(
        fixture,
        &serde_json::to_string(&matrix_snapshot_value(fixture, now)).unwrap_or_default(),
    )
}

fn matrix_host_holder_present(fixture: &MatrixFixture) -> bool {
    fs::read_to_string(fixture.roots.host_lease_path())
        .map(|text| !text.trim().is_empty())
        .unwrap_or(false)
}

fn matrix_pending_marker_exists(fixture: &MatrixFixture) -> bool {
    fixture
        .roots
        .pending_cleanup_path(&fixture.run_id)
        .map(|path| path.exists())
        .unwrap_or(false)
}

fn matrix_assert_no_held_locks(fixture: &MatrixFixture, context: &str, allow_host_holder: bool) {
    let lease = stage_engine::locks::HostLease::new(fixture.roots.host_lease_path());
    assert!(
        !lease.claim_held().unwrap_or(true),
        "{context}: host lease claim still held"
    );
    let stage_lock =
        stage_engine::locks::StageLock::new(&fixture.roots.runtime_root, "demo").unwrap();
    assert!(
        stage_lock.holder().unwrap_or(None).is_none(),
        "{context}: stage lock holder record still present"
    );
    assert!(
        stage_engine::locks::StageLock::workspace(&fixture.roots.runtime_root, "demo")
            .unwrap()
            .holder()
            .unwrap_or(None)
            .is_none(),
        "{context}: workspace lock holder record still present"
    );
    let holder_path = fixture.roots.host_lease_path();
    if holder_path.exists() {
        let text = fs::read_to_string(&holder_path).unwrap_or_default();
        assert!(
            !text.trim().is_empty(),
            "{context}: empty host lease holder file remains"
        );
        let holder: stage_engine::locks::LeaseHolder =
            serde_json::from_str(&text).unwrap_or_else(|error| {
                panic!("{context}: unreadable host lease holder file: {error}")
            });
        assert_eq!(
            holder.stage, "demo",
            "{context}: unexpected host lease holder stage"
        );
        assert!(
            allow_host_holder,
            "{context}: host lease holder file still present: {holder:?}"
        );
    }
}

fn matrix_action_errors(action: &MatrixActionResult) -> Vec<stage_core::error::StageError> {
    match action {
        MatrixActionResult::Run(Ok(outcome)) => outcome.envelope.errors.clone(),
        MatrixActionResult::Run(Err(error)) => vec![error.clone()],
        MatrixActionResult::Recover(Ok(report)) => {
            let mut errors = report.errors.clone();
            for operation in &report.recovered_operations {
                errors.extend(operation.errors.clone());
            }
            errors
        }
        MatrixActionResult::Recover(Err(error)) => vec![error.clone()],
        MatrixActionResult::Lifecycle(Ok(_)) => Vec::new(),
        MatrixActionResult::Lifecycle(Err(error)) => vec![error.clone()],
        MatrixActionResult::Capture(Ok(())) => Vec::new(),
        MatrixActionResult::Capture(Err(error)) => vec![error.clone()],
        MatrixActionResult::Mutation(Ok(())) => Vec::new(),
        MatrixActionResult::Mutation(Err(error)) => vec![error.clone()],
        MatrixActionResult::Approvals(Ok(())) => Vec::new(),
        MatrixActionResult::Approvals(Err(error)) => vec![error.clone()],
        MatrixActionResult::Evidence(Ok(_)) => Vec::new(),
        MatrixActionResult::Evidence(Err(error)) => vec![error.clone()],
    }
}

fn matrix_action_surfaced_injected(
    action: &MatrixActionResult,
    boundary: &str,
    class: stage_core::durable::DurableWriteClass,
) -> bool {
    matrix_action_errors(action).iter().any(|error| {
        error
            .durable_write
            .as_ref()
            .is_some_and(|write| write.boundary == boundary && write.class == class)
    })
}

fn matrix_assert_derived_views_rebuilt(fixture: &MatrixFixture, now: u64) {
    let journal = Journal::new(fixture.roots.journal_path());
    let records = journal.committed_idempotency_records().unwrap();
    let mut expected = serde_json::Map::new();
    for record in records {
        expected.insert(
            record.scope.ledger_key(),
            serde_json::to_value(&record).unwrap(),
        );
    }
    let expected = Value::Object(expected);
    let view_path = fixture.roots.idempotency_path();
    let actual = match fs::read_to_string(&view_path) {
        Ok(text) => serde_json::from_str::<Value>(&text).unwrap(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Value::Object(serde_json::Map::new())
        }
        Err(error) => panic!("read idempotency view: {error}"),
    };
    assert_eq!(
        actual, expected,
        "idempotency view must be rebuilt from the authoritative journal by normal recovery"
    );
    if let Some(replayed) = journal.replay_stage("demo", now + 1000).unwrap() {
        let runtime = stage_engine::state::RuntimeStore::new(
            fixture.roots.stage_runtime_path("demo").unwrap(),
        )
        .load("demo", now + 1000)
        .unwrap();
        assert_eq!(
            serde_json::to_value(&runtime).unwrap(),
            serde_json::to_value(&replayed).unwrap(),
            "runtime view must agree with the authoritative journal"
        );
    }
}

fn matrix_assert_reads_return_journal_state_without_rewriting_view(
    engine: &Engine,
    fixture: &MatrixFixture,
    now: u64,
) {
    let journal = Journal::new(fixture.roots.journal_path());
    let runtime_path = fixture.roots.stage_runtime_path("demo").unwrap();
    let before = fs::read(&runtime_path).ok();
    let status = engine.lifecycle_status("demo").unwrap();
    let stages = engine.lifecycle_stages().unwrap();
    let after = fs::read(&runtime_path).ok();
    assert_eq!(
        before, after,
        "read-only lifecycle queries must not rewrite a deferred runtime.json"
    );
    if let Some(replayed) = journal.replay_stage("demo", now + 1000).unwrap() {
        assert_eq!(
            status, replayed,
            "lifecycle_status must return the journal-correct runtime"
        );
        let listed = stages
            .iter()
            .find(|runtime| runtime.stage == "demo")
            .unwrap();
        assert_eq!(
            *listed, replayed,
            "lifecycle_stages must return the journal-correct runtime"
        );
    }
}

#[test]
fn generated_write_failure_matrix_covers_every_observed_boundary() {
    use stage_core::durable::DurableWriteClass;
    use std::sync::Mutex;
    let now = 1_790_007_000;
    let started = std::time::Instant::now();
    let mut total_boundaries = 0usize;
    let mut derived_boundaries = 0usize;
    let mut failures: Vec<String> = Vec::new();
    let mut failures_by_family: std::collections::BTreeMap<MatrixFamily, usize> =
        std::collections::BTreeMap::new();
    let mut boundaries_by_family: std::collections::BTreeMap<MatrixFamily, (usize, usize)> =
        std::collections::BTreeMap::new();
    let live_roots = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for scenario in MatrixScenario::ALL {
        let observe_fixture =
            matrix_fixture_tracked(scenario, now, "write-observe", Some(&live_roots));
        let recorded: Arc<Mutex<Vec<(String, DurableWriteClass)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let rec = recorded.clone();
        matrix_action(
            scenario,
            &observe_fixture,
            now,
            Some(Arc::new(
                move |boundary: &str, class: stage_core::durable::DurableWriteClass| {
                    rec.lock().unwrap().push((boundary.to_owned(), class));
                },
            )),
        );
        let boundaries = recorded.lock().unwrap().clone();
        assert!(
            !boundaries.is_empty(),
            "scenario {} observed no write boundaries",
            scenario.name()
        );
        let scenario_derived = boundaries
            .iter()
            .filter(|(_, class)| *class == DurableWriteClass::DerivedView)
            .count();
        total_boundaries += boundaries.len();
        derived_boundaries += scenario_derived;
        let family_entry = boundaries_by_family
            .entry(scenario.family())
            .or_insert((0, 0));
        family_entry.0 += boundaries.len();
        family_entry.1 += scenario_derived;
        matrix_cleanup(&observe_fixture.root);
        drop(observe_fixture);
        assert_eq!(
            live_roots.load(Ordering::SeqCst),
            0,
            "scenario {} leaked a matrix root during observation",
            scenario.name()
        );

        for (index, (boundary, class)) in boundaries.iter().enumerate() {
            let label = format!(
                "scenario {} family={} boundary {index} ({boundary}, {class:?})",
                scenario.name(),
                scenario.family().name()
            );
            let check = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let skip = boundaries[..index]
                    .iter()
                    .filter(|(name, _)| name == boundary)
                    .count();
                let write_fixture = matrix_fixture_tracked(
                    scenario,
                    now,
                    &format!("write-fail-{index}"),
                    Some(&live_roots),
                );
                stage_core::durable::fail_next_nth(boundary, skip);
                let action = matrix_action_result(scenario, &write_fixture, now, None);
                assert!(
                    !stage_core::durable::failure_armed(),
                    "injected write failure at {boundary} (skip {skip}) was not consumed"
                );
                let surfaced = matrix_action_surfaced_injected(&action, boundary, *class);
                if *class == DurableWriteClass::DerivedView && scenario.is_recovery() {
                    assert!(
                        matches!(&action, MatrixActionResult::Recover(Ok(_))),
                        "derived view failure during recovery must defer, not abort: {action:?}"
                    );
                }
                if *class == DurableWriteClass::Authoritative {
                    assert!(
                        surfaced,
                        "authoritative boundary failure was not surfaced by operation: {action:?}"
                    );
                }
                let journal = Journal::new(write_fixture.roots.journal_path());
                let pending = journal.pending_operations().unwrap_or_default();
                let pending_mutations = journal.pending_mutations().unwrap_or_default();
                let marker_exists = matrix_pending_marker_exists(&write_fixture);
                let cleanup_fault = matches!(
                    scenario,
                    MatrixScenario::CleanupFail | MatrixScenario::CrashDuringRecovery
                );
                let allow_host_holder = cleanup_fault
                    || scenario.is_recovery()
                    || !pending.is_empty()
                    || !pending_mutations.is_empty()
                    || marker_exists;
                matrix_assert_no_held_locks(&write_fixture, &label, allow_host_holder);

                match scenario.family() {
                    MatrixFamily::RunRecovery | MatrixFamily::Lifecycle => {
                        if !pending.is_empty() {
                            let pending_ids: Vec<String> =
                                pending.iter().map(|op| op.op_id.clone()).collect();
                            let before = journal.read_all().unwrap();
                            let next = Engine::new(
                                write_fixture.roots.clone(),
                                write_fixture.platform.bundle(),
                            )
                            .run_test(&request(
                                &format!("{}-next-{index}", write_fixture.run_id),
                                &write_fixture.loaded,
                                write_fixture.plan.clone(),
                                ModeId::Twin,
                            ));
                            match next {
                                Ok(_) => {
                                    let after = journal.pending_operations().unwrap_or_default();
                                    assert!(
                                        after
                                            .iter()
                                            .all(|op| !pending_ids.contains(&op.op_id)),
                                        "successful next operation must have reconciled pending journal: {after:?}"
                                    );
                                }
                                Err(error) => {
                                    assert_eq!(
                                        error.code,
                                        stage_core::error::ErrorCode::DaemonRecoveryRequired,
                                        "next operation refusal must be daemon.recovery_required or succeed after in-process reconciliation, never policy.lease_conflict/state_stale: {error:?}"
                                    );
                                    assert_eq!(
                                        journal.read_all().unwrap(),
                                        before,
                                        "refused next operation must not mutate the journal"
                                    );
                                }
                            }
                        }
                    }
                    MatrixFamily::MutationLedger => {
                        if !pending_mutations.is_empty() {
                            let before = journal.read_all().unwrap();
                            let next = journal.mutation_begin(
                                &matrix_mutation_scope(),
                                "mutation-hash",
                                now + 200,
                            );
                            assert!(
                                matches!(
                                    next,
                                    Ok(stage_engine::journal::MutationBegin::Pending { .. })
                                ),
                                "pending mutation must refuse execution before reconciliation: {next:?}"
                            );
                            assert_eq!(
                                journal.read_all().unwrap(),
                                before,
                                "refused mutation must not mutate the journal"
                            );
                        } else {
                            let _ = stage_platform::approvals::load_approvals(
                                &write_fixture.roots.state_root,
                            )
                            .unwrap();
                        }
                    }
                    MatrixFamily::ApprovalsWal => {
                        let _ = stage_platform::approvals::load_approvals(
                            &write_fixture.roots.state_root,
                        )
                        .unwrap();
                    }
                    MatrixFamily::EvidenceOps => {}
                }

                let crash_fixture = matrix_fixture_tracked(
                    scenario,
                    now,
                    &format!("write-crash-ref-{index}"),
                    Some(&live_roots),
                );
                if *class == DurableWriteClass::DerivedView && scenario.is_recovery() {
                    let _ = matrix_action_result(scenario, &crash_fixture, now, None);
                } else {
                    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                    let hook_calls = calls.clone();
                    let target = index;
                    let hook = Arc::new(
                        move |_boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                            if hook_calls.fetch_add(1, Ordering::SeqCst) == target {
                                stage_core::durable::inject_crash();
                            }
                        },
                    );
                    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        matrix_action_result(scenario, &crash_fixture, now, Some(hook))
                    }));
                    assert!(crashed.is_err(), "reference crash was not injected");
                }

                match scenario.family() {
                    MatrixFamily::RunRecovery | MatrixFamily::Lifecycle => {
                        let write_engine = Engine::new(
                            write_fixture.roots.clone(),
                            write_fixture.platform.bundle(),
                        );
                        if *class == DurableWriteClass::DerivedView {
                            matrix_assert_reads_return_journal_state_without_rewriting_view(
                                &write_engine,
                                &write_fixture,
                                now,
                            );
                        }
                        let write_report = write_engine
                            .recover(now + 1000, 600)
                            .unwrap_or_else(|error| panic!("recovery failed: {error:?}"));
                        if *class == DurableWriteClass::DerivedView {
                            matrix_assert_derived_views_rebuilt(&write_fixture, now);
                        }
                        let crash_engine = Engine::new(
                            crash_fixture.roots.clone(),
                            crash_fixture.platform.bundle(),
                        );
                        let crash_report = crash_engine
                            .recover(now + 1000, 600)
                            .unwrap_or_else(|error| panic!("reference recovery failed: {error:?}"));
                        let write_state = matrix_recovered_semantic_state(&write_fixture, now);
                        let crash_state = matrix_recovered_semantic_state(&crash_fixture, now);
                        if write_state != crash_state {
                            panic!(
                                "write failure recovered state differs from crash recovery state: {}",
                                matrix_diff_summary(&write_state, &crash_state)
                            );
                        }
                        assert!(Journal::new(write_fixture.roots.journal_path())
                            .pending_operations()
                            .unwrap()
                            .is_empty());
                        let marker_exists = matrix_pending_marker_exists(&write_fixture);
                        assert_eq!(
                            matrix_host_holder_present(&write_fixture),
                            marker_exists,
                            "host-lease holder file must match pending-cleanup marker"
                        );
                        assert_eq!(
                            matrix_host_holder_present(&crash_fixture),
                            matrix_pending_marker_exists(&crash_fixture),
                            "crash reference host-lease holder file must match pending-cleanup marker"
                        );
                        matrix_assert_no_held_locks(
                            &write_fixture,
                            &format!("{label} after recovery"),
                            marker_exists,
                        );
                        let report2 = write_engine.recover(now + 1001, 600).unwrap();
                        let report3 = write_engine.recover(now + 1002, 600).unwrap();
                        assert_eq!(report2, report3, "repeated recovery not idempotent");
                        assert_eq!(
                            matrix_state_snapshot(&write_fixture, &report2, now),
                            matrix_state_snapshot(&write_fixture, &report3, now),
                            "journal/runtime/views changed on repeated recovery"
                        );
                        let crash_report2 = crash_engine.recover(now + 1001, 600).unwrap();
                        let crash_report3 = crash_engine.recover(now + 1002, 600).unwrap();
                        assert_eq!(
                            crash_report2, crash_report3,
                            "crash reference repeated recovery not idempotent"
                        );
                        let _ = (write_report, crash_report);
                    }
                    MatrixFamily::MutationLedger => {
                        matrix_mutation_recover(&write_fixture, now + 1000)
                            .unwrap_or_else(|error| panic!("mutation recovery failed: {error:?}"));
                        matrix_mutation_recover(&crash_fixture, now + 1000).unwrap_or_else(
                            |error| panic!("crash mutation recovery failed: {error:?}"),
                        );
                        let write_state = matrix_recovered_semantic_state(&write_fixture, now);
                        let crash_state = matrix_recovered_semantic_state(&crash_fixture, now);
                        if write_state != crash_state {
                            panic!(
                                "write failure recovered mutation state differs from crash recovery state: {}",
                                matrix_diff_summary(&write_state, &crash_state)
                            );
                        }
                        assert!(Journal::new(write_fixture.roots.journal_path())
                            .pending_mutations()
                            .unwrap()
                            .is_empty());
                        matrix_mutation_recover(&write_fixture, now + 1001).unwrap();
                        let snapshot_a = matrix_recovered_semantic_state(&write_fixture, now);
                        matrix_mutation_recover(&write_fixture, now + 1002).unwrap();
                        let snapshot_b = matrix_recovered_semantic_state(&write_fixture, now);
                        assert_eq!(
                            snapshot_a, snapshot_b,
                            "repeated mutation recovery changed state"
                        );
                        matrix_assert_no_held_locks(
                            &write_fixture,
                            &format!("{label} after recovery"),
                            false,
                        );
                    }
                    MatrixFamily::EvidenceOps => {
                        let write_state = matrix_recovered_semantic_state(&write_fixture, now);
                        let crash_state = matrix_recovered_semantic_state(&crash_fixture, now);
                        if scenario == MatrixScenario::EvidenceImport
                            && boundary == "store.set_tree_read_only"
                        {
                            // A crash after the publishing rename cannot clean up, so the
                            // complete (unsealed) bundle remains. A write failure rolls the
                            // published bundle back; every other byte of state must agree.
                            matrix_assert_import_seal_rolled_back(&write_state, &crash_state);
                        } else if write_state != crash_state {
                            panic!(
                                "write failure state differs from crash state: {}",
                                matrix_diff_summary(&write_state, &crash_state)
                            );
                        }
                    }
                    MatrixFamily::ApprovalsWal => {
                        let write_records = stage_platform::approvals::load_approvals(
                            &write_fixture.roots.state_root,
                        )
                        .unwrap_or_else(|error| panic!("approvals recovery failed: {error:?}"));
                        let crash_records = stage_platform::approvals::load_approvals(
                            &crash_fixture.roots.state_root,
                        )
                        .unwrap_or_else(|error| {
                            panic!("crash approvals recovery failed: {error:?}")
                        });
                        assert_eq!(write_records, crash_records, "approvals recovery mismatch");
                        let write_state = matrix_recovered_semantic_state(&write_fixture, now);
                        let crash_state = matrix_recovered_semantic_state(&crash_fixture, now);
                        if write_state != crash_state {
                            panic!(
                                "write failure recovered approvals state differs from crash recovery state: {}",
                                matrix_diff_summary(&write_state, &crash_state)
                            );
                        }
                        let first = matrix_recovered_semantic_state(&write_fixture, now);
                        let again = stage_platform::approvals::load_approvals(
                            &write_fixture.roots.state_root,
                        )
                        .unwrap();
                        assert_eq!(write_records, again);
                        assert_eq!(
                            first,
                            matrix_recovered_semantic_state(&write_fixture, now),
                            "repeated approvals recovery changed state"
                        );
                        matrix_assert_no_held_locks(
                            &write_fixture,
                            &format!("{label} after recovery"),
                            false,
                        );
                    }
                }
                matrix_cleanup(&write_fixture.root);
                matrix_cleanup(&crash_fixture.root);
            }));
            if let Err(panic) = check {
                let message = panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
                    .unwrap_or_else(|| String::from("non-string panic"));
                failures.push(format!("{label}: {message}"));
                *failures_by_family.entry(scenario.family()).or_insert(0) += 1;
                eprintln!("FAIL {label}: {message}");
            }
            let live = live_roots.load(Ordering::SeqCst);
            if live != 0 {
                let message = format!("{label}: leaked {live} matrix root(s)");
                failures.push(message.clone());
                *failures_by_family.entry(scenario.family()).or_insert(0) += 1;
                eprintln!("FAIL {message}");
            }
        }
    }
    for family in MatrixFamily::ALL {
        let scenarios = MatrixScenario::ALL
            .iter()
            .filter(|scenario| scenario.family() == family)
            .count();
        let (boundaries, derived) = boundaries_by_family.get(&family).copied().unwrap_or((0, 0));
        let failures_count = failures_by_family.get(&family).copied().unwrap_or(0);
        eprintln!(
            "write-failure matrix family {}: scenarios={} boundaries={} derived={} failures={}",
            family.name(),
            scenarios,
            boundaries,
            derived,
            failures_count
        );
    }
    eprintln!(
        "write-failure matrix: scenarios={} boundaries={} derived={} failures={} runtime={:?}",
        MatrixScenario::ALL.len(),
        total_boundaries,
        derived_boundaries,
        failures.len(),
        started.elapsed()
    );
    assert!(
        failures.is_empty(),
        "write-failure matrix failures ({}):\n{}",
        failures.len(),
        failures.to_vec().join("\n")
    );
}

#[test]
fn recovery_report_skips_busy_stage_with_holder_and_errors_on_unreadable_busy_lock() {
    use std::fs::OpenOptions;
    let now = 1_790_006_200;
    let (root, roots, loaded, plan, _counter, platform) =
        crash_fixture("recovery-skip-report", now);
    let run_id = "run-20261220T165000Z-a1b2c3d4";
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.phase.execute" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.run_test(&request(run_id, &loaded, plan, ModeId::Twin))
    }));
    assert!(crashed.is_err());
    let busy = stage_engine::locks::StageLock::new(&roots.runtime_root, "demo").unwrap();
    busy.acquire(
        "other:op",
        "other-op",
        4242,
        now,
        platform.bundle().probe.as_ref(),
    )
    .unwrap();
    let report = Engine::new(roots.clone(), platform.bundle())
        .recover(now + 1000, 600)
        .unwrap();
    assert!(report.recovered_operations.is_empty(), "{report:?}");
    assert_eq!(report.skipped.len(), 1, "{report:?}");
    assert_eq!(report.skipped[0].stage, "demo");
    assert_eq!(report.skipped[0].reason, "stage_lock_busy");
    assert_eq!(
        report.skipped[0].holder.as_ref().unwrap()["op_id"],
        "other-op"
    );
    busy.release("other:op", "other-op").unwrap();
    stage_testkit::cleanup_temp_root(&root);

    let (root, roots, loaded, plan, _counter, platform) =
        crash_fixture("recovery-skip-unreadable", now);
    let run_id = "run-20261220T165001Z-b1b2c3d4";
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.phase.execute" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.run_test(&request(run_id, &loaded, plan, ModeId::Twin))
    }));
    assert!(crashed.is_err());
    let lock = stage_engine::locks::StageLock::new(&roots.runtime_root, "demo").unwrap();
    create_private_dir_all(lock.path().parent().unwrap());
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(lock.path())
        .unwrap();
    held.try_lock().unwrap();
    let error = Engine::new(roots.clone(), platform.bundle())
        .recover(now + 1000, 600)
        .unwrap_err();
    assert_eq!(error.code, stage_core::error::ErrorCode::DaemonBusy);
    let _ignored = held.unlock();
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn recovery_reports_terminal_journal_missing_cleanup_verdict() {
    let now = 1_790_006_300;
    let root = temp_root("missing-cleanup-recovery");
    let roots = EngineRoots::under(&root);
    create_private_dir_all(roots.journal_path().parent().unwrap());
    fs::write(
        roots.journal_path(),
        "{\"schema_version\":1,\"ts_unix\":1,\"op_id\":\"op\",\"kind\":\"outcome_committed\",\"outcome\":{}}\n",
    )
    .unwrap();
    let error = Engine::new(roots.clone(), FakePlatform::new(now).bundle())
        .recover(now + 1000, 600)
        .unwrap_err();
    assert!(
        error.message.contains("cleanup"),
        "expected cleanup schema error, got: {}",
        error.message
    );
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn terminal_repair_unverified_cleanup_transitions_idle_and_down_runtime_to_failed() {
    use stage_core::error::{ErrorCode, Phase, ResidualState, StageError};
    use stage_core::lifecycle::{StageRuntime, StageState};
    use stage_engine::journal::CleanupVerdict;
    use stage_engine::journal::{JournalEntry, JournalEvent};
    use stage_engine::state::RuntimeStore;
    let now = 1_790_006_400;
    for initial in [StageState::Idle, StageState::Down] {
        let root = temp_root(&format!("terminal-repair-{}", initial.as_str()));
        let roots = EngineRoots::under(&root);
        let platform = FakePlatform::new(now);
        let journal = Journal::new(roots.journal_path());
        let op_id = "run-terminal:stage.test";
        let run_id = "run-20261220T170000Z-a1b2c3d4";
        journal
            .append_synced(&JournalEntry::new(
                now,
                op_id,
                JournalEvent::OpCreated {
                    op_kind: String::from("stage.test"),
                    stage: String::from("demo"),
                    run_id: String::from(run_id),
                    mode: ModeId::Twin,
                    owner: String::from("tester"),
                    params_hash: String::from("hash"),
                    idempotency_scope: None,
                },
            ))
            .unwrap();
        journal
            .append_synced(&JournalEntry::new(
                now + 1,
                op_id,
                JournalEvent::OutcomeFailed {
                    error: StageError::new(
                        ErrorCode::CleanupVerificationFailed,
                        Phase::Cleanup,
                        "cleanup did not verify",
                    ),
                    cleanup: CleanupVerdict::from_residual(ResidualState {
                        session_present: Some(true),
                        ..ResidualState::default()
                    }),
                },
            ))
            .unwrap();
        let runtime_path = roots.stage_runtime_path("demo").unwrap();
        let mut runtime = StageRuntime::new("demo", now);
        runtime.state = initial;
        RuntimeStore::new(runtime_path.clone())
            .save(&runtime)
            .unwrap();
        let engine = Engine::new(roots.clone(), platform.bundle());
        let report = engine.recover(now + 1000, 600).unwrap();
        assert!(report.errors.is_empty(), "{report:?}");
        let repaired = RuntimeStore::new(runtime_path)
            .load("demo", now + 1000)
            .unwrap();
        assert_eq!(
            repaired.state,
            StageState::Failed,
            "initial {initial:?} must repair to failed"
        );
        let entries = journal.read_all().unwrap();
        assert_eq!(
            entries
                .iter()
                .filter(|entry| matches!(entry.event, JournalEvent::OpCompleted { .. }))
                .count(),
            1
        );
        assert!(roots.pending_cleanup_path(run_id).unwrap().is_file());
        let report2 = engine.recover(now + 1001, 600).unwrap();
        let report3 = engine.recover(now + 1002, 600).unwrap();
        assert_eq!(report2, report3);
        assert_eq!(journal.read_all().unwrap(), entries);
        stage_testkit::cleanup_temp_root(&root);
    }
}

#[test]
fn recovery_skips_workspace_lock_busy_and_sweep_spares_skipped_process() {
    use stage_engine::supervisor::{ProcessKind, ProcessLedger, ProcessLedgerRecord};
    use std::os::unix::process::CommandExt;
    let now = 1_790_005_250;
    let (root, roots, loaded, plan, _counter, platform) =
        crash_fixture("recover-workspace-busy", now);
    let run_id = "run-20261220T162150Z-a1b2c3d4";
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.phase.execute" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.run_test(&request(run_id, &loaded, plan.clone(), ModeId::Twin))
    }));
    assert!(crashed.is_err());
    let child = std::process::Command::new("sleep")
        .arg("30")
        .process_group(0)
        .spawn()
        .unwrap();
    let pid = child.id();
    let identity = platform
        .bundle()
        .probe
        .start_identity(pid)
        .expect("process start identity");
    let ledger = ProcessLedger::new(roots.process_ledger_path());
    ledger
        .append(&ProcessLedgerRecord {
            schema_version: 1,
            ts_unix: now,
            event: String::from("started"),
            kind: ProcessKind::Job,
            pid,
            pgid: pid,
            start_identity: Some(identity),
            argv_hash: String::from("hash"),
            owner_op: String::from("other-op"),
            stage: String::from("demo"),
            run_id: String::from(run_id),
            outcome: None,
        })
        .unwrap();
    let workspace = stage_engine::locks::StageLock::workspace(&roots.runtime_root, "demo").unwrap();
    workspace
        .acquire(
            "other:op",
            "workspace-other",
            4242,
            now,
            platform.bundle().probe.as_ref(),
        )
        .unwrap();
    let recovery = Engine::new(roots.clone(), platform.bundle());
    let report = recovery.recover(now + 1000, 600).unwrap();
    assert!(report.recovered_operations.is_empty(), "{report:?}");
    let skip = report
        .skipped
        .iter()
        .find(|skip| skip.reason == "workspace_lock_busy")
        .expect("workspace lock skip reported");
    assert_eq!(skip.stage, "demo");
    assert_eq!(skip.holder.as_ref().unwrap()["op_id"], "workspace-other");
    assert!(
        platform.bundle().probe.alive(pid).unwrap(),
        "sweep must not kill processes of a stage skipped due to a busy workspace lock"
    );
    let mut child = child;
    workspace.release("other:op", "workspace-other").unwrap();
    let report = recovery.recover(now + 1001, 600).unwrap();
    assert_eq!(report.recovered_operations.len(), 1, "{report:?}");
    let _ignored = child.wait();
    assert!(!platform.bundle().probe.alive(pid).unwrap());
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn recovery_skips_busy_stage_while_other_stages_continue() {
    use stage_engine::journal::{JournalEntry, JournalEvent};
    let now = 1_790_005_270;
    let (root, roots, loaded, plan, _counter, platform) = crash_fixture("recover-other-stage", now);
    let run_id = "run-20261220T162250Z-a1b2c3d4";
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.phase.execute" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.run_test(&request(run_id, &loaded, plan, ModeId::Twin))
    }));
    assert!(crashed.is_err());
    let journal = Journal::new(roots.journal_path());
    let other_op = "run-other:stage.test";
    journal
        .append_synced(&JournalEntry::new(
            now + 1,
            other_op,
            JournalEvent::OpCreated {
                op_kind: String::from("stage.test"),
                stage: String::from("other"),
                run_id: String::from("run-other"),
                mode: ModeId::Twin,
                owner: String::from("tester"),
                params_hash: String::from("hash"),
                idempotency_scope: None,
            },
        ))
        .unwrap();
    let busy = stage_engine::locks::StageLock::new(&roots.runtime_root, "demo").unwrap();
    busy.acquire(
        "other:op",
        "busy-demo",
        4242,
        now,
        platform.bundle().probe.as_ref(),
    )
    .unwrap();
    let report = Engine::new(roots.clone(), platform.bundle())
        .recover(now + 1000, 600)
        .unwrap();
    assert_eq!(report.skipped.len(), 1, "{report:?}");
    assert_eq!(report.skipped[0].stage, "demo");
    assert!(
        report
            .recovered_operations
            .iter()
            .any(|operation| operation.op_id == other_op),
        "other stage must continue: {report:?}"
    );
    assert!(
        !report
            .recovered_operations
            .iter()
            .any(|operation| operation.op_id.contains(run_id)),
        "busy stage must remain skipped: {report:?}"
    );
    let pending = journal.pending_operations().unwrap();
    assert!(pending.iter().any(|operation| operation.stage == "demo"));
    assert!(!pending.iter().any(|operation| operation.op_id == other_op));
    busy.release("other:op", "busy-demo").unwrap();
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn generated_crash_matrix_covers_compaction_boundaries() {
    use stage_engine::journal::{JournalEvent, JournalLimits};
    use std::sync::Mutex;

    let now = 1_790_007_000;
    let limits = JournalLimits {
        max_entries: 6,
        max_bytes: 64 * 1024,
        max_idempotency_records: 16,
        idempotency_ttl_secs: 86_400,
    };
    let build = |label: &str| -> (
        stage_test_support::ShortTempRoot,
        EngineRoots,
        LoadedStagefile,
        stage_core::stagefile::Plan,
        PathBuf,
        FakePlatform,
    ) {
        let root = temp_root(&format!("compaction-{label}"));
        let project = root.join("project");
        create_private_dir_all(&project);
        copy_fixtures(&project);
        let counter = root.join("counter.txt");
        let yaml = simple_yaml(&format!(
            "  env:\n    COUNTER_FILE: {}\n",
            counter.to_string_lossy()
        ));
        let loaded = load_project(&project, &yaml);
        write_script(
            &project,
            "tests/smoke.sh",
            "#!/bin/sh\nset -eu\necho run >> \"$COUNTER_FILE\"\nexit 0\n",
        );
        let plan = plan_for(&loaded, ModeId::Twin);
        let platform = FakePlatform::new(now);
        let roots = EngineRoots::under(&root);
        (root, roots, loaded, plan, counter, platform)
    };
    let run_request =
        |run_id: &str, loaded: &LoadedStagefile, plan: &stage_core::stagefile::Plan| {
            let mut req = request(run_id, loaded, plan.clone(), ModeId::Twin);
            req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
                0,
                "tests.run",
                "compact-key",
            ));
            req
        };

    // Record every durable boundary of a run that crosses multiple compaction thresholds.
    let (root, roots, loaded, plan, _counter, platform) = build("observe");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    let engine = Engine::new(roots.clone(), platform.bundle())
        .with_journal_limits(limits)
        .with_durable_write_hook(Arc::new(
            move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                rec.lock().unwrap().push(boundary.to_owned());
            },
        ));
    let req = run_request("run-20261220T170000Z-a1b2c3d4", &loaded, &plan);
    let outcome = engine.run_test(&req).unwrap();
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    let boundaries = recorded.lock().unwrap().clone();
    eprintln!(
        "compaction crash matrix: scenarios=1 boundaries={}",
        boundaries.len()
    );
    for required in [
        "journal.compact_snapshot_published",
        "journal.compact_journal_published",
        "journal.append_synced.op_created",
        "journal.append_synced.outcome_committed",
    ] {
        assert!(
            boundaries.iter().any(|boundary| boundary == required),
            "missing boundary {required} in {boundaries:?}"
        );
    }
    let snapshot = Journal::with_limits(roots.journal_path(), limits)
        .snapshot()
        .unwrap()
        .expect("snapshot written");
    assert!(snapshot.generation >= 1);
    stage_testkit::cleanup_temp_root(&root);

    for (index, boundary) in boundaries.iter().enumerate() {
        let (root, roots, loaded, plan, counter, platform) = build(&format!("crash-{index}"));
        let calls = Arc::new(AtomicU64::new(0));
        let hook_calls = calls.clone();
        let target = index as u64;
        let hook = Arc::new(
            move |_boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                if hook_calls.fetch_add(1, Ordering::SeqCst) == target {
                    stage_core::durable::inject_crash();
                }
            },
        );
        let crashing = Engine::new(roots.clone(), platform.bundle())
            .with_journal_limits(limits)
            .with_durable_write_hook(hook);
        let run_id = format!("run-20261220T1701{:02}Z-a1b2c3d4", index % 100);
        let req = run_request(&run_id, &loaded, &plan);
        let crashed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crashing.run_test(&req)));
        assert!(
            crashed.is_err(),
            "compaction crash at boundary {index} ({boundary}) did not crash"
        );

        let recovery = Engine::new(roots.clone(), platform.bundle()).with_journal_limits(limits);
        let report = recovery
            .recover(now + 1000, 600)
            .unwrap_or_else(|err| panic!("recover failed after crash at {boundary}: {err:?}"));
        assert!(
            report
                .recovered_operations
                .iter()
                .all(|op| op.errors.is_empty()),
            "recovery errors after crash at {boundary}: {report:?}"
        );
        let journal = Journal::with_limits(roots.journal_path(), limits);
        let entries_after_first = journal.read_all().unwrap();
        let snapshot_after_first = journal.snapshot().unwrap();
        let report2 = recovery.recover(now + 1001, 600).unwrap();
        let report3 = recovery.recover(now + 1002, 600).unwrap();
        assert_eq!(
            report2, report3,
            "recovery not idempotent after crash at {boundary}"
        );
        assert_eq!(
            journal.read_all().unwrap(),
            entries_after_first,
            "journal changed on repeated recovery after crash at {boundary}"
        );
        assert_eq!(
            journal.snapshot().unwrap(),
            snapshot_after_first,
            "snapshot changed on repeated recovery after crash at {boundary}"
        );

        let mut replay_req = request(
            &format!("{run_id}-replay"),
            &loaded,
            plan.clone(),
            ModeId::Twin,
        );
        replay_req.idempotency_scope = Some(stage_engine::journal::IdempotencyScope::new(
            0,
            "tests.run",
            "compact-key",
        ));
        let replay = Engine::new(roots.clone(), platform.bundle())
            .with_journal_limits(limits)
            .run_test(&replay_req);
        let journal = Journal::with_limits(roots.journal_path(), limits);
        let entries = journal.read_all().unwrap();
        let active_ops: std::collections::BTreeSet<&str> =
            entries.iter().map(|entry| entry.op_id.as_str()).collect();
        assert!(
            active_ops.len() <= 2,
            "historical completed operations accumulated after crash at {boundary}: {active_ops:?}"
        );
        assert!(
            entries.len() <= 64,
            "compacted journal grew unbounded after crash at {boundary}: {}",
            entries.len()
        );
        if journal.snapshot().unwrap().is_none() {
            assert!(
                entries.len() <= limits.max_entries + 24,
                "uncompacted journal grew past bounds after crash at {boundary}: {}",
                entries.len()
            );
        }
        assert!(
            journal
                .idempotency_record(&stage_engine::journal::IdempotencyScope::new(
                    0,
                    "tests.run",
                    "compact-key"
                ))
                .unwrap()
                .is_some(),
            "idempotency record lost after crash at {boundary}"
        );
        let mut ops = std::collections::BTreeSet::new();
        for entry in &entries {
            if matches!(entry.event, JournalEvent::OpCreated { .. }) {
                ops.insert(entry.op_id.clone());
            }
        }
        for op_id in &ops {
            let terminal = entries
                .iter()
                .filter(|entry| {
                    entry.op_id == *op_id
                        && matches!(
                            entry.event,
                            JournalEvent::OutcomeCommitted { .. }
                                | JournalEvent::OutcomeFailed { .. }
                        )
                })
                .count();
            let completed = entries
                .iter()
                .filter(|entry| {
                    entry.op_id == *op_id && matches!(entry.event, JournalEvent::OpCompleted { .. })
                })
                .count();
            assert_eq!(terminal, 1, "terminal outcome count at {boundary}");
            assert_eq!(completed, 1, "op completed count at {boundary}");
        }
        let lease_after = roots.host_lease_path().exists();
        let marker_after = roots.pending_cleanup_path(&run_id).unwrap().exists();
        assert_eq!(
            lease_after, marker_after,
            "lease/marker mismatch after crash at {boundary}"
        );
        let runtime_path = roots.stage_runtime_path("demo").unwrap();
        let runtime = stage_engine::state::RuntimeStore::new(runtime_path)
            .load("demo", now + 1000)
            .unwrap();
        if lease_after {
            assert_eq!(
                runtime.state,
                stage_core::lifecycle::StageState::Failed,
                "unverified cleanup must end failed at {boundary}"
            );
        }
        if let Ok(outcome) = &replay {
            let fresh_replay_id = format!("{run_id}-replay");
            assert!(
                outcome.run_id == run_id || outcome.run_id == fresh_replay_id,
                "unexpected replay run id {} at {boundary}",
                outcome.run_id
            );
            let verified_clean = outcome.cleanup.effective_verified();
            assert_eq!(
                lease_after, !verified_clean,
                "lease/cleanup mismatch at {boundary}"
            );
            if let Some(path) = &outcome.bundle_path {
                let verified = verify_bundle(path).unwrap();
                assert_eq!(verified.verdict.rc, outcome.verdict.rc);
                let events = fs::read_to_string(path.join("events.ndjson")).unwrap();
                let finalized = events
                    .lines()
                    .filter(|line| {
                        serde_json::from_str::<Value>(line)
                            .map(|value| value["type"] == "run.finalized")
                            .unwrap_or(false)
                    })
                    .count();
                assert_eq!(finalized, 1, "run.finalized count at {boundary}");
            }
        } else if let Err(err) = &replay {
            assert_ne!(
                err.details["recoverable"], true,
                "permanent recoverable error at {boundary}: {err:?}"
            );
        }
        if let Ok(text) = fs::read_to_string(&counter) {
            assert!(
                text.lines().count() <= 1,
                "replay re-executed test after crash at {boundary}"
            );
        }
        for summary in stage_core::evidence_v2::list_bundles(&roots.evidence_root).unwrap() {
            assert!(
                summary.error.is_none() && verify_bundle(&summary.path).is_ok(),
                "unverified bundle left after crash at {boundary}: {summary:?}"
            );
        }
        stage_testkit::cleanup_temp_root(&root);
    }
}

#[test]
fn explicit_lifecycle_up_down_verifies_session_viewer_and_idempotence() {
    use stage_core::lifecycle::StageState;
    use stage_engine::engine::LifecycleRequest;
    let now = 1_790_008_000;
    let root = temp_root("lifecycle");
    let platform = FakePlatform::new(now);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let req = LifecycleRequest {
        op_id: String::from("op-up-1"),
        stage: String::from("demo"),
        mode: ModeId::Twin,
        owner: String::from("tester"),
        idempotency_scope: None,
        params_hash: String::from("hash"),
        lease_ttl_secs: 60,
    };
    let up = engine.lifecycle_up(&req).unwrap();
    assert_eq!(up.state, StageState::Ready);
    assert!(!up.idempotent);
    assert_eq!(up.runtime.mode(), Some(ModeId::Twin));
    let snapshot = platform.snapshot();
    assert!(snapshot.session_present);
    assert!(snapshot.viewer_connected);
    assert_eq!(snapshot.session_login_count, 1);
    assert!(!roots.host_lease_path().exists());

    let again = engine
        .lifecycle_up(&LifecycleRequest {
            op_id: String::from("op-up-2"),
            ..req.clone()
        })
        .unwrap();
    assert!(again.idempotent);
    assert_eq!(again.state, StageState::Ready);
    assert_eq!(platform.snapshot().session_login_count, 1);

    let down = engine
        .lifecycle_down(&LifecycleRequest {
            op_id: String::from("op-down-1"),
            ..req.clone()
        })
        .unwrap();
    assert_eq!(down.state, StageState::Down);
    let snapshot = platform.snapshot();
    assert!(!snapshot.session_present);
    assert!(!snapshot.viewer_connected);
    assert!(!roots.host_lease_path().exists());

    let again = engine
        .lifecycle_down(&LifecycleRequest {
            op_id: String::from("op-down-2"),
            ..req
        })
        .unwrap();
    assert!(again.idempotent);
    assert_eq!(again.state, StageState::Down);
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn real_write_failures_without_seam_follow_class_contract() {
    use stage_core::durable::DurableWriteClass;
    use stage_engine::engine::LifecycleRequest;
    let now = 1_790_008_000;

    // Authoritative class: a 0500 evidence root makes the real host-lease claim open fail.
    let root = temp_root("real-fail-authoritative");
    let project = root.join("project");
    create_private_dir_all(&project);
    copy_fixtures(&project);
    let loaded = load_project(&project, &simple_yaml(""));
    write_script(&project, "tests/smoke.sh", SMOKE_PASS);
    let plan = plan_for(&loaded, ModeId::Twin);
    let roots = EngineRoots::under(&root);
    create_private_dir_all(&roots.evidence_root);
    fs::set_permissions(&roots.evidence_root, fs::Permissions::from_mode(0o500)).unwrap();
    let probe = roots.evidence_root.join(".permission-probe");
    if fs::write(&probe, b"x").is_ok() {
        fs::remove_file(&probe).unwrap();
        fs::set_permissions(&roots.evidence_root, fs::Permissions::from_mode(0o700)).unwrap();
        stage_testkit::cleanup_temp_root(&root);
        panic!(
            "not run: permissions not enforced (root): real authoritative write-failure check requires chmod 0500 to deny writes"
        );
    } else {
        let platform = FakePlatform::new(now);
        let engine = Engine::new(roots.clone(), platform.bundle());
        let error = engine
            .run_test(&request(
                "run-20261220T165000Z-a1b2c3d4",
                &loaded,
                plan,
                ModeId::Twin,
            ))
            .unwrap_err();
        fs::set_permissions(&roots.evidence_root, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            error.code,
            stage_core::error::ErrorCode::HostIoError,
            "{error:?}"
        );
        let durable = error
            .durable_write
            .as_ref()
            .expect("typed durable write error");
        assert_eq!(durable.class, DurableWriteClass::Authoritative);
        assert_eq!(durable.boundary, "lock.open_private_file");
        assert!(
            error.message.contains("Permission denied") || error.message.contains("permission"),
            "{error:?}"
        );
        assert!(!roots.host_lease_path().exists());
        assert!(Journal::new(roots.journal_path())
            .pending_operations()
            .unwrap_or_default()
            .is_empty());
        assert!(stage_core::evidence_v2::list_bundles(&roots.evidence_root)
            .unwrap()
            .is_empty());
        stage_testkit::cleanup_temp_root(&root);
    }

    // DerivedView class: a 0500 stage-view directory makes the real runtime view save fail.
    let root = temp_root("real-fail-derived");
    let roots = EngineRoots::under(&root);
    let stages_dir = roots.state_root.join("stages");
    create_private_dir_all(&stages_dir);
    fs::set_permissions(&roots.state_root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&stages_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let probe = stages_dir.join(".permission-probe");
    if fs::write(&probe, b"x").is_ok() {
        fs::remove_file(&probe).unwrap();
        fs::set_permissions(&stages_dir, fs::Permissions::from_mode(0o700)).unwrap();
        stage_testkit::cleanup_temp_root(&root);
        panic!(
            "not run: permissions not enforced (root): real derived-view write-failure check requires chmod 0500 to deny writes"
        );
    } else {
        let platform = FakePlatform::new(now);
        let engine = Engine::new(roots.clone(), platform.bundle());
        let request = LifecycleRequest {
            op_id: String::from("run-20261220T165001Z-b1b2c3d4"),
            stage: String::from("demo"),
            mode: ModeId::Twin,
            owner: String::from("test-owner"),
            idempotency_scope: None,
            params_hash: String::from("real-derived"),
            lease_ttl_secs: 60,
        };
        let error = engine.lifecycle_up(&request).unwrap_err();
        fs::set_permissions(&stages_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            error.code,
            stage_core::error::ErrorCode::HostIoError,
            "{error:?}"
        );
        let durable = error
            .durable_write
            .as_ref()
            .expect("typed durable write error");
        assert_eq!(durable.class, DurableWriteClass::DerivedView);
        assert_eq!(durable.boundary, "runtime.view.save");
        assert!(
            error.message.contains("Permission denied") || error.message.contains("permission"),
            "{error:?}"
        );
        let journal = Journal::new(roots.journal_path());
        assert!(journal
            .pending_operations()
            .unwrap()
            .iter()
            .any(|operation| operation.op_id == request.op_id));
        let recovery = engine.recover(now + 1000, 600).unwrap();
        assert!(recovery.errors.is_empty(), "{recovery:?}");
        assert!(journal.pending_operations().unwrap().is_empty());
        assert!(!roots.host_lease_path().exists());
        let replayed = journal
            .replay_stage("demo", now + 1000)
            .unwrap()
            .expect("journal stage replay");
        let view =
            stage_engine::state::RuntimeStore::new(roots.stage_runtime_path("demo").unwrap())
                .load("demo", now + 1000)
                .unwrap();
        assert_eq!(
            serde_json::to_value(&view).unwrap(),
            serde_json::to_value(&replayed).unwrap(),
            "normal recovery must rebuild the runtime view from the authoritative journal"
        );
        stage_testkit::cleanup_temp_root(&root);
    }
}

#[test]
fn configured_account_and_secret_in_correlation_id_never_leak_into_bundle_or_export() {
    let root = temp_root("corr-redaction");
    let project = root.join("project");
    fs::create_dir_all(&project).unwrap();
    copy_fixtures(&project);
    let secret_env = format!("STAGE_CORR_SECRET_{}", std::process::id());
    let secret_value = String::from("zebra-quartz-7788");
    std::env::set_var(&secret_env, &secret_value);
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [twin]
  default: twin
profiles:
  default:
    env:
      HOME: __FIXTURE_ACCOUNT_HOME__
environment:
  fixture_home: ./fixtures/profile
secrets:
  API_TOKEN:
    from: host-env
    name: __SECRET_ENV__
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 30s
"#
    .replace("__SECRET_ENV__", &secret_env)
    .replace(
        "__FIXTURE_ACCOUNT_HOME__",
        &format!("/{}/{}/home", "Users", "fixture-account"),
    );
    let loaded = load_project(&project, yaml.as_ref());
    write_script(
        &project,
        "tests/smoke.sh",
        "#!/bin/sh\nset -eu\necho \"corr=$STAGE_CORRELATION_ID\"\nexit 0\n",
    );
    let plan = plan_for(&loaded, ModeId::Twin);
    let platform = FakePlatform::new(1_790_004_000);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    let run_id = "run-20261220T160000Z-a1b2c3d4";
    let raw_correlation = format!("corr-fixture-account-{secret_value}");
    let mut run_request = request(run_id, &loaded, plan, ModeId::Twin);
    run_request.correlation_id = Some(raw_correlation.clone());
    let outcome = engine.run_test(&run_request).unwrap();
    std::env::remove_var(&secret_env);
    assert!(outcome.envelope.ok, "{:?}", outcome.envelope.errors);
    let bundle_path = outcome.bundle_path.unwrap();
    let expected = "corr-<USER>-<REDACTED>";
    let bundle_text = all_text_under(&bundle_path);
    for forbidden in [
        "fixture-account",
        secret_value.as_str(),
        raw_correlation.as_str(),
    ] {
        assert!(
            !bundle_text.contains(forbidden),
            "bundle leaked {forbidden}"
        );
    }
    let events = fs::read_to_string(bundle_path.join("events.ndjson")).unwrap();
    let mut saw_event = false;
    for line in events.lines() {
        let value: Value = serde_json::from_str(line).unwrap();
        assert_eq!(value["correlation_id"], expected);
        saw_event = true;
    }
    assert!(saw_event);
    let provenance: Value =
        serde_json::from_str(&fs::read_to_string(bundle_path.join("provenance.json")).unwrap())
            .unwrap();
    assert_eq!(provenance["invocation"]["correlation_id"], expected);
    let export_path = root.join("corr-export.tar.gz");
    let export_redactor = Redactor::for_single_user("local-user", "/tmp/local-home")
        .unwrap()
        .with_accounts(
            vec![format!("/{}/{}", "Users", "fixture-account")],
            vec![String::from("fixture-account")],
        )
        .with_known_secrets(std::slice::from_ref(&secret_value));
    let options = stage_platform::evidence_archive::ExportOptions {
        include_logs: true,
        ..stage_platform::evidence_archive::ExportOptions::default()
    };
    stage_platform::evidence_archive::write_export_file(
        &roots.evidence_root,
        run_id,
        &export_path,
        &options,
        &export_redactor,
        1_790_004_100,
    )
    .unwrap();
    let entries = stage_platform::evidence_archive::read_tar_gz(&export_path).unwrap();
    let export_text: String = entries
        .iter()
        .map(|(name, bytes)| format!("{name}\n{}\n", String::from_utf8_lossy(bytes)))
        .collect();
    for forbidden in [
        "fixture-account",
        secret_value.as_str(),
        raw_correlation.as_str(),
    ] {
        assert!(
            !export_text.contains(forbidden),
            "export leaked {forbidden}"
        );
    }
    stage_testkit::cleanup_temp_root(&root);
}

/// Prepares the staging layout the engine prepares before it creates a bundle writer.
fn create_bundle_writer(
    root: &std::path::Path,
    run_id: &str,
    mode: stage_core::mode::ModeId,
    run: &stage_core::evidence_v2::RunRecord,
    redactor: &stage_core::redact::Redactor,
) -> Result<stage_core::evidence_v2::BundleWriter, stage_core::error::StageError> {
    let staging = stage_core::evidence_v2::staging_path(root, run_id);
    for dir in [
        staging.clone(),
        staging.join("artifacts"),
        staging.join("screenshots"),
        staging.join("logs"),
        staging.join("logs/tests"),
        root.join("runs").join(mode.as_str()),
    ] {
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
        }
        .map_err(|error| {
            stage_core::error::StageError::new(
                stage_core::error::ErrorCode::HostEvidenceWriteFailed,
                stage_core::error::Phase::Report,
                format!("prepare {}: {error}", dir.display()),
            )
        })?;
    }
    stage_core::evidence_v2::BundleWriter::create(root, run_id, mode, run, redactor)
}

fn lifecycle_request(op: &str) -> stage_engine::engine::LifecycleRequest {
    stage_engine::engine::LifecycleRequest {
        op_id: op.to_owned(),
        stage: String::from("demo"),
        mode: ModeId::Twin,
        owner: String::from("tester"),
        idempotency_scope: None,
        params_hash: String::from("hash"),
        lease_ttl_secs: 60,
    }
}

#[test]
fn lifecycle_down_does_not_treat_an_unreadable_process_ledger_as_empty() {
    use stage_core::lifecycle::StageState;
    let root = temp_root("down-bad-ledger");
    let platform = FakePlatform::new(1_790_008_000);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    engine.lifecycle_up(&lifecycle_request("op-up")).unwrap();
    // A ledger that cannot be read at all (here: a directory in its place).
    if roots.process_ledger_path().exists() {
        fs::remove_file(roots.process_ledger_path()).unwrap();
    }
    fs::create_dir(roots.process_ledger_path()).unwrap();
    let down = engine.lifecycle_down(&lifecycle_request("op-down"));
    assert!(
        down.as_ref()
            .map_or(true, |outcome| outcome.state != StageState::Down),
        "an unreadable ledger must not end in a clean down: {down:?}"
    );
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn lifecycle_down_fails_verification_when_a_live_process_cannot_be_checked() {
    use stage_core::lifecycle::StageState;
    use stage_engine::supervisor::{ProcessKind, ProcessLedger, ProcessLedgerRecord};
    let root = temp_root("down-unverified");
    let platform = FakePlatform::new(1_790_008_000);
    let roots = EngineRoots::under(&root);
    let engine = Engine::new(roots.clone(), platform.bundle());
    engine.lifecycle_up(&lifecycle_request("op-up")).unwrap();
    let mut sleeper = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    ProcessLedger::new(roots.process_ledger_path())
        .append(&ProcessLedgerRecord {
            schema_version: 1,
            ts_unix: 100,
            event: String::from("started"),
            kind: ProcessKind::Job,
            pid: sleeper.id(),
            pgid: sleeper.id(),
            // The pre-`ProcessIdentity` format: not comparable, so the process is unverifiable.
            start_identity: Some(String::from("Thu Dec 26 10:00:00 2026")),
            argv_hash: String::from("sha256:test"),
            owner_op: String::from("op-old"),
            stage: String::from("demo"),
            run_id: String::from("run-old"),
            outcome: None,
        })
        .unwrap();
    let down = engine.lifecycle_down(&lifecycle_request("op-down"));
    let clean = down
        .as_ref()
        .is_ok_and(|outcome| outcome.state == StageState::Down);
    let still_running = sleeper.try_wait().unwrap().is_none();
    drop(sleeper.kill());
    drop(sleeper.wait());
    assert!(
        still_running,
        "an unverifiable process must not be signalled"
    );
    assert!(
        !clean,
        "reported clean with an unverifiable live process: {down:?}"
    );
    stage_testkit::cleanup_temp_root(&root);
}

#[test]
fn recovery_does_not_treat_an_unprobeable_lock_as_proof_the_operation_is_inactive() {
    use std::os::unix::fs::PermissionsExt;
    let now = 1_790_006_300;
    let (root, roots, loaded, plan, _counter, platform) =
        crash_fixture("recovery-unprobeable", now);
    let run_id = "run-20261220T165002Z-c1b2c3d4";
    let hook = Arc::new(
        |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if boundary == "journal.append_synced.phase.execute" {
                stage_core::durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle()).with_durable_write_hook(hook);
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.run_test(&request(run_id, &loaded, plan, ModeId::Twin))
    }));
    assert!(crashed.is_err());
    let lock = stage_engine::locks::StageLock::new(&roots.runtime_root, "demo").unwrap();
    create_private_dir_all(lock.path().parent().unwrap());
    fs::write(lock.path(), "").unwrap();
    fs::set_permissions(lock.path(), fs::Permissions::from_mode(0o000)).unwrap();
    let result = Engine::new(roots.clone(), platform.bundle()).recover(now + 1000, 600);
    fs::set_permissions(lock.path(), fs::Permissions::from_mode(0o600)).unwrap();
    // The probe failed, so whether the operation is live is unknown: nothing may be recovered.
    assert!(
        result.as_ref().is_err() || result.as_ref().unwrap().recovered_operations.is_empty(),
        "recovered an operation whose liveness could not be probed: {result:?}"
    );
    stage_testkit::cleanup_temp_root(&root);
}
