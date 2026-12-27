#![cfg(feature = "fake-backend")]

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use stage_core::api::RpcRequest;
    use stage_core::evidence_v2::EventCategoryV2;
    use stage_engine::platform::{Clock, SystemClock};
    use stage_engine::roots::EngineRoots;
    use stage_platform::events_v2::{EventLog, EventLogConfig, EventV2};
    use staged::daemon::{Daemon, DaemonConfig, PlatformFactory};
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;

    struct Env {
        root_guard: stage_test_support::ShortTempRoot,
        root: PathBuf,
        project: PathBuf,
        work: PathBuf,
        xdg: PathBuf,
        config_path: PathBuf,
        state_root: PathBuf,
        runtime_root: PathBuf,
        evidence_root: PathBuf,
    }

    impl Env {
        fn new() -> Self {
            let root_guard = stage_test_support::short_temp_root().unwrap();
            let root = root_guard.path().to_path_buf();
            let project = root.join("project");
            let work = root.join("work");
            let xdg = root.join("xdg");
            fs::create_dir_all(&project).unwrap();
            fs::create_dir_all(&work).unwrap();
            fs::create_dir_all(xdg.join("home")).unwrap();
            fs::set_permissions(&xdg, fs::Permissions::from_mode(0o700)).unwrap();
            fs::create_dir_all(project.join("tests")).unwrap();
            fs::create_dir_all(project.join("fixtures/profile")).unwrap();
            fs::write(project.join("fixtures/profile/prefs.txt"), "seed\n").unwrap();
            let state_root = xdg.join("state/stage");
            let runtime_root = root_guard.runtime_dir().join("stage");
            stage_testkit::assert_short_socket_path(&runtime_root.join("control.sock"));
            let evidence_root = xdg.join("data/stage/evidence");
            let config_path = root.join("config/stage.toml");
            fs::create_dir_all(config_path.parent().unwrap()).unwrap();
            fs::write(
                &config_path,
                format!(
                    r#"
[mac]
ssh_host = "lab-host"
vnc_host = "192.0.2.10"
console_user = "console-user"
[stage]
name = "demo"
account = "stage-user"
uid = 502
secret_file = "~/.secret"
shared = "/Users/Shared/demo-lab"
evidence = "{}"
[shadow]
enabled = false
"#,
                    evidence_root.display()
                ),
            )
            .unwrap();
            Self {
                root_guard,
                root,
                project,
                work,
                xdg,
                config_path,
                state_root,
                runtime_root,
                evidence_root,
            }
        }

        fn command(&self, args: &[&str]) -> Command {
            let mut command = Command::new(env!("CARGO_BIN_EXE_stage"));
            command
                .args(args)
                .current_dir(&self.work)
                .env("STAGE_FILE", self.project.join("Stagefile.yaml"))
                .env("HOME", self.xdg.join("home"))
                .env("USER", "matrix-user")
                .env("XDG_CONFIG_HOME", self.xdg.join("config"))
                .env("XDG_STATE_HOME", self.xdg.join("state"))
                .env("XDG_DATA_HOME", self.xdg.join("data"))
                .env("XDG_CACHE_HOME", self.xdg.join("cache"))
                .env("XDG_RUNTIME_DIR", self.root_guard.runtime_dir())
                .env("STAGE_CONFIG", &self.config_path)
                .env_remove("STAGE_HOME")
                .env_remove("STAGE_MODE")
                .env_remove("STAGE_MODES")
                .env_remove("STAGE_PROFILE");
            command
        }

        fn run(&self, args: &[&str]) -> Value {
            let output = self.command(args).output().unwrap_or_else(|error| {
                panic!(
                    "spawn {} {:?} in {}: {error}",
                    env!("CARGO_BIN_EXE_stage"),
                    args,
                    self.project.display()
                )
            });
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
                panic!("stdout not JSON ({error}) args={args:?} stdout={stdout} stderr={stderr}")
            })
        }

        fn write_fixture(&self) {
            let script = self.project.join("tests/smoke.sh");
            fs::write(
            &script,
            "#!/bin/sh\nset -eu\nmkdir -p \"$STAGE_WORKSPACE/reports\"\necho \"artifact body\" > \"$STAGE_WORKSPACE/reports/out.txt\"\necho \"home=$HOME\"\n",
        )
        .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            fs::write(
                self.project.join("Stagefile.yaml"),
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
tests:
  - name: smoke
    run: ./tests/smoke.sh
    timeout: 10s
    requires: [gui, clipboard]
    artifacts:
      - path: reports/out.txt
        required: true
    on_success: [screenshot]
"#,
            )
            .unwrap();
        }

        fn roots(&self) -> EngineRoots {
            EngineRoots {
                state_root: self.state_root.clone(),
                runtime_root: self.runtime_root.clone(),
                evidence_root: self.evidence_root.clone(),
                run_root_base: self.state_root.join("runs"),
                driver_cli: self.state_root.join("bin/stage-driver"),
            }
        }
    }

    fn redactor_fixture() -> stage_core::redact::Redactor {
        stage_core::redact::Redactor::for_single_user("stage-test", "/tmp/stage-test-home")
            .expect("redactor")
    }

    fn factory() -> PlatformFactory {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let mut bundles = BTreeMap::new();
        for mode in [
            stage_core::mode::ModeId::Twin,
            stage_core::mode::ModeId::Shadow,
            stage_core::mode::ModeId::Bare,
        ] {
            let platform = stage_testkit::FakePlatform::matrix_with_clock(mode, clock.clone());
            bundles.insert(mode, platform.bundle());
        }
        let bundles = Arc::new(bundles);
        Arc::new(move |mode| {
            bundles.get(&mode).cloned().ok_or_else(|| {
                stage_core::error::StageError::new(
                    stage_core::error::ErrorCode::CapabilityModeUnavailable,
                    stage_core::error::Phase::Preflight,
                    "mode unavailable in matrix fixture",
                )
            })
        })
    }

    const ROOT_OPT_OUT_ENV: &str = "STAGE_READ_FAILURE_MATRIX_ALLOW_ROOT";

    fn privilege_matrix_action(is_privileged: bool, opt_out: bool) -> Result<bool, String> {
        if !is_privileged {
            return Ok(false);
        }
        if opt_out {
            return Ok(true);
        }
        Err(format!(
        "READ-FAILURE MATRIX FAIL: effective user can read chmod 000 files (root or privileged), so chmod read-failure cases would be red/vacuous; this matrix fails loudly rather than skipping silently. A CI job may opt out only by setting {ROOT_OPT_OUT_ENV}=1 explicitly."
    ))
    }

    #[test]
    fn privileged_matrix_requires_explicit_named_opt_out() {
        let _watchdog = stage_test_support::test_watchdog!();
        assert_eq!(privilege_matrix_action(false, false), Ok(false));
        assert_eq!(privilege_matrix_action(false, true), Ok(false));
        assert_eq!(privilege_matrix_action(true, true), Ok(true));
        let error = privilege_matrix_action(true, false).unwrap_err();
        assert!(error.contains(ROOT_OPT_OUT_ENV), "{error}");
        assert!(error.contains("FAIL"), "{error}");
    }

    fn privileged() -> bool {
        let probe = std::env::temp_dir().join(format!(
            "stage-rfm-privilege-probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        if fs::write(&probe, b"x").is_err() {
            return true;
        }
        let _ignored = fs::set_permissions(&probe, fs::Permissions::from_mode(0o000));
        let readable = fs::read(&probe).is_ok();
        let _ignored = fs::set_permissions(&probe, fs::Permissions::from_mode(0o600));
        let _ignored = fs::remove_file(&probe);
        readable
    }

    struct PermGuard {
        path: PathBuf,
        mode: u32,
        restored: bool,
    }

    impl PermGuard {
        fn lock(path: &Path) -> Self {
            let meta = fs::symlink_metadata(path).unwrap();
            let mode = meta.permissions().mode() & 0o7777;
            fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
            Self {
                path: path.to_path_buf(),
                mode,
                restored: false,
            }
        }

        fn restore(&mut self) {
            if !self.restored {
                let _ignored =
                    fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
                self.restored = true;
            }
        }
    }

    impl Drop for PermGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    fn collect_tree(root: &Path, out: &mut Vec<PathBuf>) {
        if !out.iter().any(|item| item == root) {
            out.push(root.to_path_buf());
        }
        let Ok(entries) = fs::read_dir(root) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            out.push(path.clone());
            if meta.is_dir() {
                collect_tree(&path, out);
            }
        }
    }

    fn within(path: &Path, ancestor: &Path) -> bool {
        path == ancestor || path.starts_with(ancestor)
    }

    fn op_request(op: &str) -> RpcRequest {
        RpcRequest {
            op: op.to_owned(),
            id: Some(format!("matrix-{op}")),
            protocol_version: Some(2),
            idempotency_key: None,
            owner: None,
            correlation_id: None,
            request_id: None,
            params: serde_json::json!({}),
        }
    }

    fn run_op(
        env: &Env,
        inner: &Arc<staged::daemon::DaemonInner>,
        run_id: &str,
        op: &str,
    ) -> Value {
        match op {
            "list" => env.run(&["evidence", "list", "--json"]),
            "show" => env.run(&["evidence", "show", run_id, "--section", "all", "--json"]),
            "verify" => env.run(&["evidence", "verify", run_id, "--json"]),
            "artifacts" => env.run(&["evidence", "artifacts", run_id, "--verify", "--json"]),
            "measurements" => env.run(&["evidence", "measurements", run_id, "--json"]),
            "prune" => env.run(&["evidence", "prune", "--dry-run", "--json"]),
            "doctor" => env.run(&["doctor", "--offline", "--json"]),
            "health" | "metrics" => {
                let rpc = if op == "health" {
                    "daemon.health"
                } else {
                    "daemon.metrics"
                };
                let uid = stage_platform::unix::current_uid().unwrap_or(0);
                // Out-of-band tamper deep inside the evidence tree is what the slower rescan and
                // `deep` requests exist to find; plain requests answer from the inventory.
                let mut request = op_request(rpc);
                request.params = serde_json::json!({"deep": true});
                let response = staged::ops::dispatch(inner, &request, uid);
                response.as_value().clone()
            }
            other => panic!("unknown matrix op {other}"),
        }
    }

    fn ok(value: &Value) -> bool {
        value.get("ok").and_then(Value::as_bool) == Some(true)
    }

    fn text_contains_path(env: &Env, text: &str, target: &Path) -> bool {
        let raw = target.to_string_lossy();
        if text.contains(raw.as_ref()) {
            return true;
        }
        // The fixture home is a configured home path, so it redacts to `<HOME>` too.
        let fixtures = env.project.join("fixtures");
        let fixture_home = fixtures.join("profile");
        for base in [&env.evidence_root, &env.project, &fixtures, &fixture_home] {
            if let Ok(suffix) = target.strip_prefix(base) {
                let redacted = if suffix.as_os_str().is_empty() {
                    String::from("<HOME>")
                } else {
                    format!("<HOME>/{}", suffix.display())
                };
                if text.contains(&redacted) {
                    return true;
                }
            }
        }
        // The temp root (and its first component, the short root itself) redacts to `<TMP>`;
        // the rest of the path stays, so the target is named by its stable suffix.
        temp_suffix_in(text, &env.root, target)
    }

    /// True when `text` names `target` as `<TMP>/<suffix>` (or a bare `<TMP>` for the root
    /// itself), or a path below it, like the raw-path substring check does; the suffix must
    /// end at a path boundary (`/`, or a character that cannot continue a file name).
    fn temp_suffix_in(text: &str, root: &Path, target: &Path) -> bool {
        let Ok(suffix) = target.strip_prefix(root) else {
            return false;
        };
        let needle = if suffix.as_os_str().is_empty() {
            String::from("<TMP>")
        } else {
            format!("<TMP>/{}", suffix.display())
        };
        text.match_indices(&needle).any(|(at, found)| {
            !text[at + found.len()..]
                .starts_with(|c: char| c.is_alphanumeric() || "._-".contains(c))
        })
    }

    fn contains_path(env: &Env, value: &Value, target: &Path) -> bool {
        let Ok(text) = serde_json::to_string(value) else {
            return false;
        };
        text_contains_path(env, &text, target)
    }

    fn short(value: &Value) -> String {
        let text = serde_json::to_string(value).unwrap_or_default();
        let cleaned = text.replace('\n', " ");
        if cleaned.chars().count() <= 320 {
            cleaned
        } else {
            format!("{}...", cleaned.chars().take(320).collect::<String>())
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum InputDomain {
        EvidenceListMetadata,
        SelectedBundle,
        EvidenceTree,
        EvidencePruneInputs,
        DoctorState,
        DoctorProject,
        DoctorConfig,
        HealthEvidence,
        HealthState,
        HealthRuntimeLocks,
        MetricsEvidence,
    }

    struct OpSpec {
        name: &'static str,
        inputs: &'static [InputDomain],
    }

    const OP_SPECS: &[OpSpec] = &[
        OpSpec {
            name: "list",
            inputs: &[InputDomain::EvidenceListMetadata],
        },
        OpSpec {
            name: "show",
            inputs: &[InputDomain::SelectedBundle],
        },
        OpSpec {
            name: "verify",
            inputs: &[InputDomain::SelectedBundle],
        },
        OpSpec {
            name: "artifacts",
            inputs: &[InputDomain::SelectedBundle],
        },
        OpSpec {
            name: "measurements",
            inputs: &[InputDomain::SelectedBundle],
        },
        OpSpec {
            name: "prune",
            inputs: &[InputDomain::EvidencePruneInputs],
        },
        OpSpec {
            name: "doctor",
            inputs: &[
                InputDomain::DoctorConfig,
                InputDomain::DoctorProject,
                InputDomain::DoctorState,
                InputDomain::EvidenceTree,
            ],
        },
        OpSpec {
            name: "health",
            inputs: &[
                InputDomain::HealthEvidence,
                InputDomain::HealthState,
                InputDomain::HealthRuntimeLocks,
            ],
        },
        OpSpec {
            name: "metrics",
            inputs: &[InputDomain::MetricsEvidence],
        },
    ];

    #[test]
    fn read_failure_matrix_covers_every_read_boundary() {
        // The exhaustive matrix runs minutes of CLI children under load; the default 300s bound is too short.
        let _watchdog = stage_test_support::watchdog("read_failure_matrix", 3600);
        let opt_out = std::env::var(ROOT_OPT_OUT_ENV).as_deref() == Ok("1");
        match privilege_matrix_action(privileged(), opt_out) {
            Ok(false) => {}
            Ok(true) => {
                eprintln!(
                "READ-FAILURE MATRIX SKIPPED under privilege with explicit opt-out {ROOT_OPT_OUT_ENV}=1"
            );
                return;
            }
            Err(message) => panic!("{message}"),
        }
        let env = Env::new();
        env.write_fixture();
        let run = env.run(&["test", "--mode", "twin", "--backend", "fake", "--json"]);
        let run_id = run["run_id"]
            .as_str()
            .unwrap_or_else(|| panic!("fixture test failed: {run}"))
            .to_owned();
        let pinned = env.run(&[
            "evidence",
            "pin",
            &run_id,
            "--reason",
            "matrix fixture",
            "--json",
        ]);
        assert!(ok(&pinned), "pin fixture failed: {pinned}");

        // Populate legacy, composite, pins/cleanup/trash/staging trees.
        let legacy_id = "20261201-010000-legacy";
        let legacy_dir = env.evidence_root.join("runs").join(legacy_id);
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(
            legacy_dir.join("verdict.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "rc": 0,
                "console_verdict": "clean",
                "result": "pass",
                "created_at": "2026-12-01T01:00:00Z",
                "tests": [{"name": "legacy-smoke", "status": "pass"}]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            legacy_dir.join("manifest.json"),
            r#"{"schema_version":1,"artifacts":[]}"#,
        )
        .unwrap();
        fs::write(
            legacy_dir.join("measurements.json"),
            format!(
                r#"{{"schema_version":1,"run_id":"{legacy_id}","measurements":[],"legacy":true}}"#
            ),
        )
        .unwrap();
        fs::write(legacy_dir.join("events.ndjson"), "{\"event\":\"legacy\"}\n").unwrap();

        let shadow_id = "20261201-020000-shadow";
        let shadow_dir = env.evidence_root.join("shadow").join(shadow_id);
        fs::create_dir_all(&shadow_dir).unwrap();
        fs::write(
            shadow_dir.join("verdict.json"),
            r#"{"result":"pass","created_at":"2026-12-01T02:00:00Z"}"#,
        )
        .unwrap();

        fs::write(
            env.evidence_root
                .join("composite-20261201-030000-legacyc.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "overall": "certified",
                "twin_run_id": run_id,
                "shadow_run_id": ""
            }))
            .unwrap(),
        )
        .unwrap();
        let composites = env.evidence_root.join("composites");
        fs::create_dir_all(&composites).unwrap();
        fs::write(
            composites.join("comp-20261201-040000.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "created_at": "2026-12-01T04:00:00Z",
                "overall": "certified",
                "twin_run_id": run_id,
                "shadow_run_id": ""
            }))
            .unwrap(),
        )
        .unwrap();

        let pending = env.evidence_root.join("pending-cleanup");
        fs::create_dir_all(&pending).unwrap();
        fs::write(
            pending.join(format!("{run_id}.json")),
            serde_json::to_string(&serde_json::json!({
                "kind": "pending_cleanup",
                "run_id": run_id
            }))
            .unwrap(),
        )
        .unwrap();

        let trash = env.evidence_root.join(".trash/leftover-run");
        fs::create_dir_all(&trash).unwrap();
        fs::write(trash.join("file"), b"left").unwrap();

        let staging = env.evidence_root.join("staging/fresh-entry");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("keep.txt"), b"fresh").unwrap();

        let bundles = env.evidence_root.join("doctor-bundles");
        fs::create_dir_all(&bundles).unwrap();
        fs::write(bundles.join("old.stage-diag.tar.gz"), b"diag").unwrap();

        // Valid daemon state + logs + health/metrics.
        let daemon_config = DaemonConfig {
            redactor: Some(
                stage_core::redact::Redactor::for_single_user(
                    "console-user",
                    "/tmp/stage-console-home",
                )
                .expect("redactor"),
            ),
            ..DaemonConfig::default()
        };
        let daemon =
            Daemon::new(env.roots(), factory(), Arc::new(SystemClock), daemon_config).unwrap();
        let inner = daemon.inner.clone();

        // Populate the runtime lock root with one live, OS-locked stage lock so the healthy
        // baseline has real lock metadata to inspect.
        let runtime_locks = env.runtime_root.join("locks");
        stage_platform::store::ensure_private_dir(&runtime_locks).unwrap();
        let runtime_lock_path = runtime_locks.join("stage-matrix.lock");
        stage_platform::store::write_atomic_private(
        &runtime_lock_path,
        br#"{"schema_version":1,"name":"stage-matrix","owner":"matrix:op","op_id":"op-1","pid":1,"acquired_at_unix":1}"#,
        0o600,
    )
    .unwrap();
        let runtime_lock_guard = stage_platform::store::lock_exclusive(&runtime_lock_path).unwrap();

        // Generate a valid events archive and retained-floor state.
        let event_log = EventLog::with_config(
            env.evidence_root.clone(),
            EventLogConfig {
                max_active_bytes: 10,
                max_archives: 5,
                ..EventLogConfig::default()
            },
            redactor_fixture(),
        );
        for index in 0..3u64 {
            let mut event = EventV2::new(
                1_790_000_000 + index,
                0,
                "matrix.fixture",
                EventCategoryV2::Evidence,
                format!("matrix fixture event {index}"),
            )
            .with_action(Some(String::from("matrix.fixture")));
            event.data = serde_json::json!({"index": index, "padding": "x".repeat(80)});
            event_log.append(event, 1_790_000_000 + index).unwrap();
        }
        let log = stage_platform::daemon_log::DaemonLog::new(
            &env.state_root,
            1024,
            5,
            redactor_fixture(),
        );
        for index in 0..12 {
            log.record(
                1_790_000_000 + index,
                "info",
                "daemon",
                "matrix.fixture.log",
                None,
                None,
                None,
                &format!("matrix log line {index} {}", "padding ".repeat(20)),
            )
            .unwrap();
        }
        // Refresh derived health snapshot with the complete fixture present.
        let baseline_health = run_op(&env, &inner, &run_id, "health");
        assert!(
            ok(&baseline_health),
            "baseline health failed: {baseline_health}"
        );

        // Baseline sanity: every operation is clean before any chmod.
        for spec in OP_SPECS {
            let op = spec.name;
            let value = run_op(&env, &inner, &run_id, op);
            assert!(ok(&value), "baseline {op} failed: {value}");
            if op == "health" {
                assert_eq!(value["result"]["status"], "ok", "baseline health: {value}");
            }
        }

        let bundle_dir = env.evidence_root.join("runs/twin").join(&run_id);
        let selected_bundle = bundle_dir.clone();
        let mut targets = Vec::new();
        collect_tree(&env.evidence_root, &mut targets);
        collect_tree(&env.state_root, &mut targets);
        collect_tree(&env.runtime_root, &mut targets);
        collect_tree(&env.project, &mut targets);
        targets.push(env.config_path.clone());
        targets.sort();
        targets.dedup();

        let is_evidence = |path: &Path| within(path, &env.evidence_root);
        let is_state = |path: &Path| within(path, &env.state_root);
        let runtime_locks_dir = env.runtime_root.join("locks");

        let list_relevant = |path: &Path| -> bool {
            if !is_evidence(path) {
                return false;
            }
            if matches!(
                path,
                p if p == env.evidence_root
                    || p == env.evidence_root.join("runs")
                    || p == env.evidence_root.join("runs/twin")
                    || p == env.evidence_root.join("shadow")
                    || p == env.evidence_root.join("composites")
                    || p == env.evidence_root.join("runs").join(legacy_id)
                    || p == env.evidence_root.join("shadow").join(shadow_id)
            ) {
                return true;
            }
            if path.is_file() {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if matches!(name, "run.json" | "verdict.json" | "import.json") {
                    return true;
                }
                if path.starts_with(env.evidence_root.join("composites")) && name.ends_with(".json")
                {
                    return true;
                }
                if path.parent() == Some(env.evidence_root.as_path())
                    && name.starts_with("composite-")
                    && name.ends_with(".json")
                {
                    return true;
                }
            }
            if path.is_dir() {
                for name in ["run.json", "verdict.json", "import.json"] {
                    if path.join(name).exists() {
                        return true;
                    }
                }
            }
            false
        };

        let selected_op_relevant = |path: &Path| -> bool {
            within(path, &selected_bundle) || within(&selected_bundle, path)
        };

        let prune_relevant = |path: &Path| -> bool {
            if !is_evidence(path) {
                return false;
            }
            if path == env.evidence_root
                || path == env.evidence_root.join("runs")
                || path == env.evidence_root.join("shadow")
                || path == env.evidence_root.join("composites")
                || path == env.evidence_root.join("pending-cleanup")
                || path == env.evidence_root.join("pins.json")
            {
                return true;
            }
            if path.starts_with(env.evidence_root.join("runs"))
                || path.starts_with(env.evidence_root.join("shadow"))
                || path.starts_with(env.evidence_root.join("composites"))
                || path.starts_with(env.evidence_root.join("pending-cleanup"))
            {
                return true;
            }
            if path.parent() == Some(env.evidence_root.as_path()) && path.is_file() {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                return (name.starts_with("composite-") && name.ends_with(".json"))
                    || name == "pins.json";
            }
            false
        };

        let doctor_state = |path: &Path| -> bool {
            path == env.state_root
                || path == env.state_root.join("logs")
                || path == env.state_root.join("logs/daemon.ndjson")
                || path == env.state_root.join("health.json")
                || path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("journal."))
        };
        let health_state = |path: &Path| -> bool {
            path == env.state_root
                || within(path, &env.state_root.join("stages"))
                || path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("journal."))
        };
        let runtime_lock_input = |path: &Path| -> bool {
            path == env.runtime_root
                || path == runtime_locks_dir
                || within(path, &runtime_locks_dir)
        };
        let domain_contains = |domain: InputDomain, path: &Path| -> bool {
            match domain {
                InputDomain::EvidenceListMetadata => list_relevant(path),
                InputDomain::SelectedBundle => selected_op_relevant(path),
                InputDomain::EvidenceTree => is_evidence(path),
                InputDomain::EvidencePruneInputs => prune_relevant(path),
                InputDomain::DoctorState => is_state(path) && doctor_state(path),
                InputDomain::DoctorProject => within(path, &env.project),
                InputDomain::DoctorConfig => path == env.config_path,
                InputDomain::HealthEvidence => is_evidence(path),
                InputDomain::HealthState => is_state(path) && health_state(path),
                InputDomain::HealthRuntimeLocks => runtime_lock_input(path),
                InputDomain::MetricsEvidence => is_evidence(path),
            }
        };
        let op_relevant = |op: &str, path: &Path| -> bool {
            OP_SPECS
                .iter()
                .find(|spec| spec.name == op)
                .is_some_and(|spec| {
                    spec.inputs
                        .iter()
                        .copied()
                        .any(|domain| domain_contains(domain, path))
                })
        };
        let mut reds: Vec<String> = Vec::new();
        let mut checks_evaluated = 0usize;
        for target in &targets {
            let mut guard = PermGuard::lock(target);
            for spec in OP_SPECS {
                let op = spec.name;
                let relevant = op_relevant(op, target);
                // For op-specific missing-path checks, unrelated probes that fail still must name the path.
                let value = run_op(&env, &inner, &run_id, op);
                let success = ok(&value);
                let has_path = contains_path(&env, &value, target);
                let mut verdict: Option<String> = None;
                if relevant {
                    match op {
                        "list" if success => {
                            let runs = value["result"]["runs"].as_array();
                            let has_error = runs
                                .map(|items| {
                                    items.iter().any(|item| {
                                        item.get("error").and_then(Value::as_str).is_some_and(
                                            |error| text_contains_path(&env, error, target),
                                        )
                                    })
                                })
                                .unwrap_or(false);
                            let claims_verified = runs
                                .map(|items| {
                                    items.iter().any(|item| {
                                        item.get("verified").and_then(Value::as_bool) == Some(true)
                                            || item.get("integrity").and_then(Value::as_str)
                                                == Some("verified")
                                    })
                                })
                                .unwrap_or(false);
                            if !has_error || claims_verified {
                                verdict = Some(format!(
                                    "list succeeded without error path/claiming verified: {}",
                                    short(&value)
                                ));
                            }
                        }
                        "health" if success => {
                            let status = value["result"]["status"].as_str().unwrap_or("unknown");
                            if status == "ok" || status == "healthy" {
                                verdict = Some(format!(
                                    "health claimed {status} for unreadable target: {}",
                                    short(&value)
                                ));
                            } else if !has_path {
                                verdict = Some(format!(
                                    "health degraded/unhealthy without target path: {}",
                                    short(&value)
                                ));
                            }
                        }
                        _ if success => {
                            verdict = Some(format!(
                                "{op} returned success for unreadable target: {}",
                                short(&value)
                            ));
                        }
                        _ => {
                            if !has_path {
                                verdict = Some(format!(
                                    "{op} failed without target path in error: {value}"
                                ));
                            }
                        }
                    }
                } else if !success && !has_path {
                    verdict = Some(format!(
                        "unrelated probe {op} failed without target path: {}",
                        short(&value)
                    ));
                }
                if relevant {
                    checks_evaluated += 1;
                }
                if let Some(reason) = verdict {
                    reds.push(format!(
                        "{} [{}] relevant={relevant}: {reason}",
                        target.strip_prefix(&env.root).unwrap_or(target).display(),
                        op
                    ));
                }
            }
            guard.restore();
            // Cases are independent: refresh the health snapshot with permissions restored, so
            // the next target's snapshot-reading probes (doctor) never see this case's failure.
            // The refresh must succeed: the daemon recovers once the path is readable again.
            let settle = run_op(&env, &inner, &run_id, "health");
            if !ok(&settle) {
                reds.push(format!(
                    "{} [settle] health did not recover after restore: {}",
                    target.strip_prefix(&env.root).unwrap_or(target).display(),
                    short(&settle)
                ));
            }
        }

        drop(runtime_lock_guard);
        let _ignored = daemon;
        eprintln!(
            "READ-FAILURE MATRIX: targets={} cases={} checked={} red={}",
            targets.len(),
            targets.len() * OP_SPECS.len(),
            checks_evaluated,
            reds.len()
        );
        assert!(
            reds.is_empty(),
            "READ-FAILURE MATRIX RED ({}):\n{}",
            reds.len(),
            reds.join("\n")
        );
    }
}
