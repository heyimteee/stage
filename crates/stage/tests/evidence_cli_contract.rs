#![cfg(feature = "fake-backend")]

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    static LIVE_ENVS: AtomicU64 = AtomicU64::new(0);

    struct Env {
        _root_guard: stage_test_support::ShortTempRoot,
        root: PathBuf,
        project: PathBuf,
        xdg: PathBuf,
        secret_env: String,
        secret_value: String,
    }

    impl Env {
        fn new(_name: &str) -> Self {
            let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
            let root_guard = stage_test_support::short_temp_root().unwrap();
            let root = root_guard.path().to_path_buf();
            let project = root.join("project");
            let xdg = root.join("xdg");
            fs::create_dir_all(&project).unwrap();
            fs::create_dir_all(xdg.join("home")).unwrap();
            fs::set_permissions(&xdg, fs::Permissions::from_mode(0o700)).unwrap();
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
            LIVE_ENVS.fetch_add(1, Ordering::SeqCst);
            Self {
                _root_guard: root_guard,
                root,
                project,
                xdg,
                secret_env: format!("STAGE_EVCLI_SECRET_{}_{}", std::process::id(), seq),
                secret_value: String::from("sk-evcli-canary-0123456789abcdef"),
            }
        }

        fn write_fixture(&self) {
            let script = self.project.join("tests/smoke.sh");
            fs::write(
            &script,
            "#!/bin/sh\nset -eu\nmkdir -p \"$STAGE_WORKSPACE/reports\"\necho \"token=$API_TOKEN\" > \"$STAGE_WORKSPACE/reports/out.txt\"\necho \"home=$HOME token=$API_TOKEN\"\n",
        )
        .unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            fs::write(
                self.project.join("Stagefile.yaml"),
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
  fixture_home: ./fixtures/profile
secrets:
  API_TOKEN:
    from: host-env
    name: {}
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
                    self.secret_env
                ),
            )
            .unwrap();
        }

        fn command(&self, args: &[&str], with_secret: bool) -> Command {
            let mut command = Command::new(env!("CARGO_BIN_EXE_stage"));
            command
                .args(args)
                .current_dir(&self.project)
                .env("HOME", self.xdg.join("home"))
                .env("USER", "cli-user")
                .env("XDG_CONFIG_HOME", self.xdg.join("config"))
                .env("XDG_STATE_HOME", self.xdg.join("state"))
                .env("XDG_DATA_HOME", self.xdg.join("data"))
                .env("XDG_CACHE_HOME", self.xdg.join("cache"))
                .env("XDG_RUNTIME_DIR", self._root_guard.runtime_dir())
                .env("STAGE_CONFIG", self.root.join("config/stage.toml"))
                .env_remove("STAGE_FILE")
                .env_remove("STAGE_MODE")
                .env_remove("STAGE_MODES")
                .env_remove("STAGE_PROFILE")
                .env_remove("STAGE_HOME");
            if with_secret {
                command.env(&self.secret_env, &self.secret_value);
            }
            command
        }

        fn run(&self, args: &[&str]) -> (i32, Value, String, String) {
            self.run_with(args, false)
        }

        fn run_with(&self, args: &[&str], with_secret: bool) -> (i32, Value, String, String) {
            let output = self.command(args, with_secret).output().unwrap();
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

    impl Drop for Env {
        fn drop(&mut self) {
            LIVE_ENVS.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn make_writable(path: &Path) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        let mode = if meta.is_dir() { 0o700 } else { 0o600 };
        if let Err(error) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
            panic!("make writable {}: {error}", path.display());
        }
        if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap().flatten() {
                make_writable(&entry.path());
            }
        }
    }

    fn all_bytes(root: &Path) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in fs::read_dir(root).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(all_bytes(&path));
            } else {
                out.extend(fs::read(&path).unwrap());
            }
        }
        out
    }

    #[test]
    fn cli_evidence_query_prune_pin_export_import_doctor_and_redaction() {
        let _watchdog = stage_test_support::test_watchdog!();
        let env = Env::new("surface");
        env.write_fixture();

        // First run with canary secret then a second run to exercise retention/prune.
        let (code, first, stdout, stderr) = env.run_with(
            &[
                "test",
                "--mode",
                "twin",
                "--backend",
                "fake",
                "--idempotency-key",
                "evcli-1",
                "--json",
            ],
            true,
        );
        assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
        let run1 = first["run_id"].as_str().unwrap().to_owned();
        let (code, second, stdout, stderr) = env.run_with(
            &["test", "--mode", "twin", "--backend", "fake", "--json"],
            true,
        );
        assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
        let run2 = second["run_id"].as_str().unwrap().to_owned();
        assert_ne!(run1, run2);

        // List / show / verify / artifacts / measurements.
        let (code, listed, stdout, _) = env.run(&["evidence", "list", "--json"]);
        assert_eq!(code, 0, "{stdout}");
        assert_eq!(listed["ok"], true);
        assert_eq!(listed["operation"], "stage.evidence.list");
        let runs = listed["result"]["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 2);
        assert!(runs
            .iter()
            .any(|item| item["id"] == run1 && item["schema"] == "v2"));

        let (code, shown, _, _) =
            env.run(&["evidence", "show", &run1, "--section", "all", "--json"]);
        assert_eq!(code, 0);
        assert_eq!(shown["result"]["verified"], true);
        let sections = &shown["result"]["sections"];
        assert_eq!(sections["summary"]["result"], "pass");
        assert_eq!(sections["tests"].as_array().unwrap().len(), 1);
        assert_eq!(
            sections["measurements"]["measurements"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert!(sections["measurements"]["measurements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["quality"] == "not_measured"
                && item["value"].is_null()
                && item["not_measured_reason"] == "capability.missing"));
        assert_eq!(
            sections["artifacts"]["artifacts"].as_array().unwrap().len(),
            2
        );
        assert!(!sections["events"].as_array().unwrap().is_empty());

        let foreign_path = format!("/{}/{}", "Users", "cli-user");
        let (code, verified, _, _) = env.run(&["evidence", "verify", &run1, "--json"]);
        assert_eq!(code, 0);
        assert_eq!(verified["result"]["verified"], true);
        let (code, artifacts, _, _) =
            env.run(&["evidence", "artifacts", &run1, "--verify", "--json"]);
        assert_eq!(code, 0);
        assert_eq!(
            artifacts["result"]["artifacts"].as_array().unwrap().len(),
            2
        );
        assert!(artifacts["result"]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["verified"] == true));
        let (code, measurements, _, _) = env.run(&[
            "evidence",
            "measurements",
            &run1,
            "--test",
            "smoke",
            "--json",
        ]);
        assert_eq!(code, 0);
        assert_eq!(
            measurements["result"]["measurements"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Tamper a bundle -> verify fails with harness integrity code and exit 5.
        let run1_dir = env.evidence_root().join("runs/twin").join(&run1);
        let verdict_path = run1_dir.join("verdict.json");
        make_writable(&run1_dir);
        fs::set_permissions(&verdict_path, fs::Permissions::from_mode(0o600)).unwrap();
        let original = fs::read(&verdict_path).unwrap();
        let mut tampered = original.clone();
        let index = tampered.len() / 2;
        tampered[index] = if tampered[index] == b' ' { b'\t' } else { b' ' };
        fs::write(&verdict_path, &tampered).unwrap();
        let (code, invalid, _, _) = env.run(&["evidence", "verify", &run1, "--json"]);
        assert_eq!(code, 5);
        assert_eq!(invalid["ok"], false);
        assert_eq!(
            invalid["errors"][0]["code"],
            "harness.evidence_integrity_failed"
        );
        fs::write(&verdict_path, &original).unwrap();

        // Pin and prune: dry-run equals apply; pinned protected; legacy never touched.
        let legacy_dir = env.evidence_root().join("runs/20261201-010000-legacy");
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(
            legacy_dir.join("verdict.json"),
            r#"{"rc":0,"console_verdict":"clean"}"#,
        )
        .unwrap();
        let (code, pinned, _, _) = env.run(&[
            "evidence",
            "pin",
            &run1,
            "--reason",
            "audit",
            "--until",
            "2099-01-01",
            "--json",
        ]);
        assert_eq!(code, 0, "{pinned}");
        let (code, dry, _, _) = env.run(&[
            "evidence",
            "prune",
            "--kind",
            "run",
            "--keep",
            "0",
            "--dry-run",
            "--json",
        ]);
        assert_eq!(code, 0, "{dry}");
        assert_eq!(dry["result"]["dry_run"], true);
        assert!(dry["result"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == run2));
        assert!(dry["result"]["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == run1 && item["reason"] == "pinned"));
        assert!(env.evidence_root().join("runs/twin").join(&run2).is_dir());
        let (code, applied, _, _) = env.run(&[
            "evidence", "prune", "--kind", "run", "--keep", "0", "--json",
        ]);
        assert_eq!(code, 0, "{applied}");
        assert_eq!(applied["result"]["entries"], dry["result"]["entries"]);
        assert_eq!(applied["result"]["skipped"], dry["result"]["skipped"]);
        assert!(!env.evidence_root().join("runs/twin").join(&run2).exists());
        assert!(env.evidence_root().join("runs/twin").join(&run1).is_dir());
        assert!(legacy_dir.join("verdict.json").is_file());
        assert!(env.evidence_root().join("tombstones.jsonl").is_file());

        // Export deterministic redacted bundle and import it as untrusted evidence.
        let export1 = env.root.join("export1.stage-export.tar.gz");
        let export2 = env.root.join("export2.stage-export.tar.gz");
        let (code, exported, stdout, _) = env.run(&[
            "evidence",
            "export",
            &run1,
            "--out",
            &export1.to_string_lossy(),
            "--json",
        ]);
        assert_eq!(code, 0, "{stdout}");
        assert_eq!(exported["result"]["format"], "bundle");
        assert_eq!(exported["result"]["redacted"], true);
        let (code, _, _, _) = env.run(&[
            "evidence",
            "export",
            &run1,
            "--out",
            &export2.to_string_lossy(),
            "--json",
        ]);
        assert_eq!(code, 0);
        assert_eq!(fs::read(&export1).unwrap(), fs::read(&export2).unwrap());
        let archive_entries = stage_platform::evidence_archive::read_tar_gz(&export1).unwrap();
        let archive_names: Vec<&str> = archive_entries
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert!(!archive_names
            .iter()
            .any(|name| name.starts_with("bundle/screenshots/")));
        assert!(!archive_names
            .iter()
            .any(|name| name.starts_with("bundle/logs/")));
        let mut archive_text = Vec::new();
        for (_, bytes) in &archive_entries {
            archive_text.extend(bytes);
        }
        let archive_text = String::from_utf8_lossy(&archive_text);
        for forbidden in [
            env.secret_value.as_str(),
            "cli-user",
            env.xdg.to_string_lossy().as_ref(),
            foreign_path.as_str(),
        ] {
            assert!(!archive_text.contains(forbidden), "leaked {forbidden}");
        }
        let (code, imported, stdout, _) =
            env.run(&["evidence", "import", &export1.to_string_lossy(), "--json"]);
        assert_eq!(code, 0, "{stdout}");
        assert_eq!(imported["result"]["trust"], "imported");
        assert_eq!(imported["result"]["original_run_id"], run1);
        let imported_id = imported["result"]["run_id"].as_str().unwrap();
        assert_ne!(imported_id, run1);
        let (code, imported_show, _, _) = env.run(&["evidence", "show", imported_id, "--json"]);
        assert_eq!(code, 0);
        assert_eq!(imported_show["result"]["trust"], "imported");
        assert_eq!(
            imported_show["result"]["sections"]["summary"]["imported"]["trust"],
            "imported"
        );
        let imported_bytes = all_bytes(&env.evidence_root().join("runs/twin").join(imported_id));
        let imported_text = String::from_utf8_lossy(&imported_bytes);
        assert!(!imported_text.contains(&env.secret_value));
        assert!(!imported_text.contains("cli-user"));
        // Tampered export archive import rejected with non-zero.
        let tampered_export = env.root.join("tampered.stage-export.tar.gz");
        let mut bytes = fs::read(&export1).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        fs::write(&tampered_export, bytes).unwrap();
        let (code, bad_import, _, _) = env.run(&[
            "evidence",
            "import",
            &tampered_export.to_string_lossy(),
            "--json",
        ]);
        assert_ne!(code, 0);
        assert_eq!(bad_import["ok"], false);
        assert_eq!(
            bad_import["errors"][0]["code"],
            "harness.evidence_integrity_failed"
        );

        // Doctor offline JSON, bundle, and safe --fix (read-only by default).
        let (code, doctor, stdout, _) = env.run(&["doctor", "--offline", "--json"]);
        assert_eq!(code, 0, "{stdout}");
        let check_ids: Vec<&str> = doctor["result"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|check| check["id"].as_str().unwrap())
            .collect();
        for required in [
            "config",
            "lease",
            "evidence.integrity",
            "evidence.permissions",
            "evidence.free_space",
            "evidence.staging",
            "evidence.cleanup",
            "events.retention",
            "lockfile",
            "mode.capabilities",
            "sip.posture",
            "guard.restore",
            "display.probe",
            "identity.signing",
            "tcc.grants",
            "helper.install",
            "daemon.health",
            "daemon.logs",
            "runs.recent_failed",
        ] {
            assert!(
                check_ids.contains(&required),
                "missing doctor check {required}: {check_ids:?}"
            );
        }
        assert!(doctor["result"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["id"] == "sip.posture" && check["status"] == "not_checked"));
        assert!(doctor["result"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["id"] == "evidence.integrity" && check["status"] == "not_checked"));
        let (code, deep_doctor, stdout, _) = env.run(&["doctor", "--offline", "--deep", "--json"]);
        assert_eq!(code, 0, "{stdout}");
        assert!(deep_doctor["result"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["id"] == "evidence.integrity" && check["status"] == "pass"));
        let bundle1 = env.root.join("doctor1.stage-diag.tar.gz");
        let bundle2 = env.root.join("doctor2.stage-diag.tar.gz");
        let (code, doc_bundle, stdout, _) = env.run(&[
            "doctor",
            "--offline",
            "--bundle",
            &bundle1.to_string_lossy(),
            "--json",
        ]);
        assert_eq!(code, 0, "{stdout}");
        assert_eq!(doc_bundle["result"]["bundle"]["redacted"], true);
        let (code, _, _, _) = env.run(&[
            "doctor",
            "--offline",
            "--bundle",
            &bundle2.to_string_lossy(),
            "--json",
        ]);
        assert_eq!(code, 0);
        assert_eq!(fs::read(&bundle1).unwrap(), fs::read(&bundle2).unwrap());
        let diag_entries = stage_platform::evidence_archive::read_tar_gz(&bundle1).unwrap();
        let diag_names: Vec<&str> = diag_entries.iter().map(|(name, _)| name.as_str()).collect();
        assert!(diag_names.contains(&"doctor.json"));
        assert!(diag_names.contains(&"manifest.json"));
        assert!(diag_names.contains(&"redaction.json"));
        let mut diag_text = Vec::new();
        for (_, bytes) in &diag_entries {
            diag_text.extend(bytes);
        }
        let diag_text = String::from_utf8_lossy(&diag_text);
        for forbidden in [
            env.secret_value.as_str(),
            env.xdg.to_string_lossy().as_ref(),
            "cli-user",
            foreign_path.as_str(),
        ] {
            assert!(
                !diag_text.contains(forbidden),
                "doctor bundle leaked {forbidden}"
            );
        }
        // --fix is explicit and only touches safe user scope.
        let (code, fixed, _, _) = env.run(&["doctor", "--offline", "--fix", "--json"]);
        assert_eq!(code, 0);
        assert!(fixed["result"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["id"] == "fix.apply" && check["status"] == "pass"));

        // Metrics/logs without daemon yield structured daemon.unavailable (exit 6).
        let (code, metrics, _, _) = env.run(&["metrics", "--json"]);
        assert_eq!(code, 6);
        assert_eq!(metrics["errors"][0]["code"], "daemon.unavailable");
        let (code, logs, _, _) = env.run(&["logs", "--component", "daemon", "--json"]);
        assert_eq!(code, 0, "{logs}");
        assert_eq!(logs["result"]["component"], "daemon");
        let logs_dir = env.xdg.join("state/stage/logs");
        fs::create_dir_all(&logs_dir).unwrap();
        fs::write(
        logs_dir.join("daemon.ndjson"),
        "{\"level\":\"info\",\"component\":\"daemon\",\"event\":\"matrix.log\",\"message\":\"shared default\"}\n",
    )
    .unwrap();
        let (code, default_logs, stdout, _) = env.run(&["logs", "--json"]);
        assert_eq!(code, 0, "{stdout}");
        assert_eq!(
            default_logs["result"]["component"],
            stage_core::api::DEFAULT_LOG_COMPONENT
        );
        assert_eq!(default_logs["result"]["count"], 1);
        let (code, follow, _, _) = env.run(&["logs", "--follow", "--json"]);
        assert_ne!(code, 0);
        assert_eq!(follow["ok"], false, "{follow}");
        assert_eq!(follow["errors"][0]["code"], "request.invalid");

        drop(env);
        assert_eq!(LIVE_ENVS.load(Ordering::SeqCst), 0, "leaked CLI test env");
    }
}
