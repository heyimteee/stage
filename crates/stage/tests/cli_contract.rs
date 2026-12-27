#![cfg_attr(
    test,
    expect(
        clippy::expect_used,
        clippy::panic,
        reason = "integration test helpers expect CLI fixture setup and panic on invariant failures"
    )
)]

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_stage")
}

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    let root = stage_test_support::short_temp_root().expect("short temp root");
    fs::create_dir_all(root.join("config")).expect("config dir");
    fs::write(
        root.join("config/stage.toml"),
        format!(
            "[mac]\nssh_host = \"lab-host\"\nvnc_host = \"192.0.2.10\"\nvnc_port = 5900\nconsole_user = \"console-user\"\nlab_dir = \"dev/stage-lab\"\n[stage]\nname = \"demo\"\naccount = \"stage-user\"\nuid = 502\nsecret_file = \"~/.secret\"\nshared = \"/Users/Shared/demo-lab\"\nevidence = \"{}\"\n[shadow]\nenabled = false\n",
            root.join("evidence").display()
        ),
    )
    .expect("default test config");
    root
}

fn cleanup(root: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test cleanup of the temporary directory is best-effort and has no error channel"
    )]
    let _ = fs::remove_dir_all(root);
}

fn run_with_env(
    root: &stage_test_support::ShortTempRoot,
    args: &[&str],
    envs: &[(&str, &str)],
) -> (i32, Value, String, String) {
    let config_file = root.join("config/stage.toml");
    let mut command = Command::new(binary());
    command
        .args(args)
        .current_dir(root)
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_RUNTIME_DIR", root.runtime_dir())
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("STAGE_CONFIG", &config_file)
        .env_remove("STAGE_FILE")
        .env_remove("STAGE_MODE")
        .env_remove("STAGE_MODES")
        .env_remove("STAGE_PROFILE");
    for (key, value) in envs {
        command.env(key, value);
    }
    let output = command.output().expect("run stage");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let json = serde_json::from_str::<Value>(stdout.trim())
        .unwrap_or_else(|error| panic!("stdout is not JSON ({error}): {stdout}\nstderr: {stderr}"));
    (output.status.code().unwrap_or(-1), json, stdout, stderr)
}

fn run(root: &stage_test_support::ShortTempRoot, args: &[&str]) -> (i32, Value, String, String) {
    run_with_env(root, args, &[])
}

fn assert_mode_status_contract(mode: &Value) {
    let status = mode["status"].as_str().expect("mode status");
    let available = mode["available"].as_bool().expect("mode available");
    let reason = mode["reason"].as_str();
    let reason_code = mode["reason_code"].as_str();
    assert_eq!(available, status == "available", "{mode}");
    match status {
        "available" => {
            assert!(reason_code.is_none(), "{mode}");
            assert!(reason.is_none(), "{mode}");
        }
        "unavailable" => {
            assert!(reason_code.is_some(), "{mode}");
            assert!(
                reason.is_some_and(|text| !text.is_empty()),
                "unavailable mode must carry a reason: {mode}"
            );
        }
        "unprobed" => {
            assert!(reason_code.is_none(), "{mode}");
            assert!(
                reason.is_some_and(|text| !text.is_empty()),
                "unprobed mode must carry a reason: {mode}"
            );
        }
        other => panic!("unknown mode status {other}: {mode}"),
    }
}

fn assert_full_sip_capability(mode: &Value) {
    let sip = &mode["sip"];
    let observed = sip["observed"].as_bool().expect("sip observed");
    let posture = sip["posture"].as_str().expect("sip posture");
    let cap = &mode["capabilities"]["full-sip"];
    if observed {
        match posture {
            "full" => {
                assert_eq!(cap["status"], "available", "{cap}");
                assert_eq!(cap["fidelity"], "native", "{cap}");
                assert_eq!(cap["observation_source"], "host_probe", "{cap}");
                assert_eq!(cap["expected_fidelity"], Value::Null, "{cap}");
                assert!(cap["reason"].is_null(), "{cap}");
            }
            "unknown" => {
                assert_eq!(cap["status"], "unprobed", "{cap}");
                assert_eq!(cap["fidelity"], Value::Null, "{cap}");
                assert_eq!(cap["observation_source"], Value::Null, "{cap}");
                assert!(
                    cap["reason"].as_str().is_some_and(|text| !text.is_empty()),
                    "{cap}"
                );
            }
            other => {
                assert!(
                    matches!(other, "custom_without_fs" | "custom_other" | "disabled"),
                    "{mode}"
                );
                assert_eq!(cap["status"], "unavailable", "{cap}");
                assert_eq!(cap["fidelity"], Value::Null, "{cap}");
                assert_eq!(cap["observation_source"], "host_probe", "{cap}");
                assert_eq!(cap["expected_fidelity"], Value::Null, "{cap}");
                assert!(
                    cap["reason"].as_str().is_some_and(|text| !text.is_empty()),
                    "{cap}"
                );
            }
        }
    } else {
        assert_eq!(posture, "unknown", "{mode}");
        assert_eq!(cap["status"], "unprobed", "{cap}");
        assert_eq!(cap["fidelity"], Value::Null, "{cap}");
        assert_eq!(cap["expected_fidelity"], "native", "{cap}");
        assert_eq!(cap["observation_source"], Value::Null, "{cap}");
    }
}

fn assert_modes_probe_contract(report: &Value) -> bool {
    let probed = report["probed"].as_bool().expect("probed bool");
    let modes = report["modes"].as_array().expect("modes array");
    for mode in modes {
        assert_mode_status_contract(mode);
        let sip = &mode["sip"];
        let observed = sip["observed"].as_bool().expect("sip observed");
        let posture = sip["posture"].as_str().expect("sip posture");
        if probed {
            assert!(observed, "probed mode must carry observed SIP: {mode}");
            assert!(
                matches!(
                    posture,
                    "full" | "custom_without_fs" | "custom_other" | "disabled"
                ),
                "probed mode must carry a valid observed SIP posture: {mode}"
            );
        } else {
            assert!(!observed, "{mode}");
            assert_eq!(posture, "unknown", "{mode}");
        }
        assert_full_sip_capability(mode);
    }
    probed
}

fn assert_plan_probe_contract(probe: &Value) -> bool {
    let probed = probe["probed"].as_bool().expect("probed bool");
    let sip = &probe["sip_posture"];
    if probed {
        assert_eq!(sip["state"], "observed", "{sip}");
        assert_eq!(sip["source"], "host_probe", "{sip}");
        assert!(
            matches!(
                sip["value"].as_str(),
                Some("full" | "custom_without_fs" | "custom_other" | "disabled")
            ),
            "probed mode must carry a valid observed SIP posture: {sip}"
        );
    } else {
        assert_eq!(sip["state"], "unprobed", "{sip}");
    }
    for mode in probe["modes"].as_array().expect("probe modes") {
        assert_mode_status_contract(mode);
        assert_full_sip_capability(mode);
        let observed = mode["sip"]["observed"]
            .as_bool()
            .expect("probe mode sip observed");
        assert_eq!(observed, probed, "{mode}");
        if !probed && mode["mode"] == "bare" {
            assert_eq!(mode["status"], "unprobed", "{mode}");
            assert!(
                mode["reason"].as_str().is_some_and(|text| !text.is_empty()),
                "{mode}"
            );
        }
    }
    probed
}

fn write_fixture(root: &Path) {
    fs::create_dir_all(root.join("tests")).expect("tests dir");
    fs::create_dir_all(root.join("fixtures/home")).expect("fixtures dir");
    fs::write(root.join("tests/smoke.sh"), "#!/bin/sh\nexit 0\n").expect("script");
    fs::write(
        root.join("fixtures").join("home").join("prefs.txt"),
        "seed\n",
    )
    .expect("fixture");
}

fn valid_yaml() -> &'static str {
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
  fixture_home: ./fixtures/home
secrets:
  API_TOKEN:
    from: host-env
    name: STAGE_API_TOKEN
tests:
  - name: smoke
    run: ./tests/smoke.sh
    args: ["--suite", "smoke"]
    timeout: 2m
    requires: [gui, clipboard]
    artifacts:
      - path: reports/
        required: true
    on_failure: [screenshot, logs]
"#
}

#[test]
fn modes_json_reports_closed_catalog_metadata_availability_and_reasons() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("modes");
    let (code, value, stdout, _) = run(&root, &["modes", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(value["ok"], true);
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["operation"], "stage.modes");
    value["cleanup"].get("status").expect("cleanup status");
    let result = &value["result"];
    assert_eq!(result["schema_version"], 1);
    assert_eq!(result["capability_catalog_version"], "1");
    let probed = assert_modes_probe_contract(result);
    let capabilities = result["capabilities"].as_array().expect("capabilities");
    let ids: Vec<&str> = capabilities
        .iter()
        .map(|entry| entry["id"].as_str().expect("id"))
        .collect();
    assert_eq!(
        ids,
        vec![
            "gui",
            "app-launch",
            "app-foreground",
            "capture-screenshot",
            "capture-recording",
            "ax",
            "pointer-input",
            "keyboard-input",
            "input-unicode",
            "real-cursor",
            "clipboard",
            "notifications",
            "notifications-dismiss",
            "locale",
            "network-loopback",
            "external-network",
            "audio-output",
            "isolated-session",
            "tcc-isolated",
            "full-sip",
            "physical-panel",
            "hardware-notch",
            "virtual-display",
            "bare-trim"
        ]
    );
    let modes = result["modes"].as_array().expect("modes");
    assert_eq!(modes.len(), 3);
    let shadow = modes.iter().find(|mode| mode["id"] == "shadow").unwrap();
    assert_eq!(shadow["available"], false);
    if probed {
        assert!(
            matches!(shadow["status"].as_str(), Some("unprobed" | "unavailable")),
            "{shadow}"
        );
    } else {
        assert_eq!(shadow["status"], "unprobed", "{shadow}");
        assert_eq!(shadow["reason_code"], Value::Null, "{shadow}");
    }
    assert_eq!(shadow["isolation"]["level"], "console_session");
    assert_eq!(shadow["memory"]["class"], "incremental");
    assert_eq!(shadow["display"]["physical"], true);
    assert_eq!(
        shadow["capabilities"]["physical-panel"]["status"],
        "unprobed"
    );
    assert_eq!(
        shadow["capabilities"]["physical-panel"]["fidelity"],
        Value::Null
    );
    assert_eq!(
        shadow["capabilities"]["physical-panel"]["expected_fidelity"],
        "native"
    );
    assert_eq!(
        shadow["capabilities"]["physical-panel"]["observation_source"],
        Value::Null
    );
    assert_eq!(
        shadow["capabilities"]["virtual-display"]["status"],
        "unprobed"
    );
    assert_eq!(
        shadow["capabilities"]["virtual-display"]["expected_fidelity"],
        "none"
    );

    let twin = modes.iter().find(|mode| mode["id"] == "twin").unwrap();
    if probed {
        assert_eq!(twin["available"], true, "{twin}");
        assert_eq!(twin["status"], "available", "{twin}");
    } else {
        assert_eq!(twin["available"], false, "{twin}");
        assert_eq!(twin["status"], "unprobed", "{twin}");
    }
    assert_eq!(twin["isolation"]["level"], "dedicated_account");
    assert_eq!(twin["display"]["width_pt"], 1800);
    assert_eq!(twin["display"]["height_pt"], 1169);
    assert_eq!(twin["display"]["backing_scale"], 2);
    assert_eq!(twin["display"]["refresh_hz"], 120);
    assert_eq!(twin["memory"]["at_rest_mb"], 0);
    assert_full_sip_capability(twin);
    assert_eq!(
        twin["capabilities"]["full-sip"]["expected_fidelity"],
        if twin["capabilities"]["full-sip"]["status"] == "unprobed" {
            Value::from("native")
        } else {
            Value::Null
        },
        "{twin}"
    );
    assert_eq!(twin["capabilities"]["physical-panel"]["status"], "unprobed");
    assert_eq!(
        twin["capabilities"]["physical-panel"]["fidelity"],
        Value::Null
    );
    assert_eq!(
        twin["capabilities"]["physical-panel"]["expected_fidelity"],
        "emulated"
    );
    assert_eq!(
        twin["capabilities"]["physical-panel"]["mechanism"],
        "virtual display matching built-in panel geometry, scale, 120 Hz and notch safe area"
    );
    assert_eq!(
        twin["capabilities"]["physical-panel"]["observation_source"],
        Value::Null
    );
    assert!(twin["capabilities"]["physical-panel"]["reason"]
        .as_str()
        .unwrap_or_default()
        .contains("expected"));
    assert_eq!(
        twin["capabilities"]["virtual-display"]["status"],
        "unprobed"
    );
    assert_eq!(
        twin["capabilities"]["virtual-display"]["expected_fidelity"],
        "native"
    );
    assert_eq!(
        twin["capabilities"]["external-network"]["status"],
        "unprobed"
    );
    assert_eq!(
        twin["capabilities"]["external-network"]["expected_fidelity"],
        "none"
    );
    let capability_entry = &twin["capabilities"]["gui"];
    for key in [
        "status",
        "fidelity",
        "expected_fidelity",
        "mechanism",
        "observation_source",
        "reason",
    ] {
        assert!(
            capability_entry.get(key).is_some(),
            "missing capability result key {key}: {capability_entry}"
        );
    }
    assert!(capability_entry.get("available").is_none());
    assert!(capability_entry.get("observed").is_none());
    assert_eq!(capability_entry["status"], "unprobed");
    assert_eq!(capability_entry["expected_fidelity"], "native");

    let bare = modes.iter().find(|mode| mode["id"] == "bare").unwrap();
    assert_eq!(bare["available"], false);
    let bare_observed = bare["sip"]["observed"].as_bool().unwrap();
    let bare_posture = bare["sip"]["posture"].as_str().unwrap();
    let bare_mismatch = bare_observed && !matches!(bare_posture, "unknown" | "custom_without_fs");
    if bare_mismatch {
        assert_eq!(bare["status"], "unavailable", "{bare}");
        assert_eq!(
            bare["reason_code"], "capability.sip_posture_mismatch",
            "{bare}"
        );
    } else {
        assert_eq!(bare["status"], "unprobed", "{bare}");
        assert_eq!(bare["reason_code"], Value::Null, "{bare}");
    }
    assert_eq!(bare["memory"]["class"], "low");
    assert_eq!(bare["memory"]["target_active_mb"], 550);
    assert_eq!(bare["memory"]["measurement"], "not_measured");
    assert_eq!(bare["capabilities"]["audio-output"]["status"], "unprobed");
    assert_eq!(
        bare["capabilities"]["audio-output"]["expected_fidelity"],
        "none"
    );
    assert_eq!(bare["capabilities"]["physical-panel"]["status"], "unprobed");
    assert_eq!(
        bare["capabilities"]["physical-panel"]["expected_fidelity"],
        "emulated"
    );
    for mode in modes {
        for (id, capability) in mode["capabilities"].as_object().expect("capabilities") {
            if id == "full-sip" {
                continue;
            }
            assert_eq!(capability["status"], "unprobed", "{capability}");
        }
    }

    let expected_bare_code = if bare_mismatch {
        "capability.sip_posture_mismatch"
    } else {
        "capability.mode_unavailable"
    };
    let expected_bare_status = if bare_mismatch {
        "unavailable"
    } else {
        "unprobed"
    };
    let (code, value, _, _) = run(&root, &["modes", "--mode", "bare", "--json"]);
    assert_eq!(code, 7);
    assert_eq!(value["ok"], false);
    assert_eq!(value["errors"][0]["code"], expected_bare_code);
    assert_eq!(value["errors"][0]["class"], "capability_failure");
    assert_eq!(
        value["result"]["modes"][2]["status"], expected_bare_status,
        "{value}"
    );
    assert_eq!(value["error_code"], "error");

    let (code, value, _, _) = run(&root, &["modes", "--mode", "shadow", "--json"]);
    assert_eq!(code, 7);
    assert_eq!(value["errors"][0]["code"], "capability.mode_unavailable");
    assert_eq!(value["result"]["modes"][0]["status"], "unprobed");

    let stdout_text = stdout;
    assert!(!stdout_text.contains(&root.to_string_lossy().into_owned()));
    cleanup(&root);
}

#[test]
fn modes_json_sources_app_cooperation_from_manifest_and_probes_read_only() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("modes-coop");
    fs::create_dir_all(root.join("App.app")).expect("bundle");
    fs::create_dir_all(root.join("tests")).expect("tests");
    fs::write(root.join("tests/smoke.sh"), "#!/bin/sh\nexit 0\n").expect("script");
    fs::write(
        root.join("Stagefile.yaml"),
        r#"
version: 1
name: demo
app:
  bundle: ./App.app
  in_app_adapter: true
tests:
  - name: smoke
    run: ./tests/smoke.sh
"#,
    )
    .expect("manifest");
    let (code, value, _, _) = run(&root, &["modes", "--json"]);
    assert_eq!(code, 0);
    assert_modes_probe_contract(&value["result"]);
    let modes = value["result"]["modes"].as_array().expect("modes");
    let shadow = modes.iter().find(|mode| mode["id"] == "shadow").unwrap();
    assert_eq!(
        shadow["capabilities"]["pointer-input"]["status"],
        "unprobed"
    );
    assert_eq!(
        shadow["capabilities"]["pointer-input"]["expected_fidelity"],
        "native"
    );
    assert_eq!(
        shadow["capabilities"]["app-foreground"]["expected_fidelity"],
        "emulated"
    );
    assert_eq!(
        shadow["capabilities"]["real-cursor"]["expected_fidelity"],
        "emulated"
    );

    fs::remove_file(root.join("Stagefile.yaml")).expect("remove manifest");
    let (code, value, _, _) = run(&root, &["modes", "--json"]);
    assert_eq!(code, 0);
    assert_modes_probe_contract(&value["result"]);
    let modes = value["result"]["modes"].as_array().expect("modes");
    for mode in modes {
        for (id, capability) in mode["capabilities"].as_object().expect("capabilities") {
            if id == "full-sip" {
                continue;
            }
            assert_eq!(capability["status"], "unprobed", "{capability}");
            assert_eq!(capability["fidelity"], Value::Null);
            assert_eq!(capability["observation_source"], Value::Null);
        }
    }
    let shadow = modes.iter().find(|mode| mode["id"] == "shadow").unwrap();
    assert_eq!(
        shadow["capabilities"]["pointer-input"]["expected_fidelity"],
        Value::Null
    );
    assert!(shadow["capabilities"]["pointer-input"]["mechanism"]
        .as_str()
        .unwrap_or_default()
        .contains("Accessibility"));
    assert_eq!(
        shadow["capabilities"]["app-foreground"]["expected_fidelity"],
        Value::Null
    );
    assert_eq!(
        shadow["capabilities"]["real-cursor"]["expected_fidelity"],
        Value::Null
    );
    assert!(shadow["capabilities"]["pointer-input"]["reason"]
        .as_str()
        .unwrap_or_default()
        .contains("depends on app cooperation"));
    cleanup(&root);
}

#[test]
fn validate_and_plan_invalid_manifest_report_all_diagnostics_sorted_in_envelope_exit_2() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("invalid");
    fs::write(
        root.join("Stagefile.yaml"),
        r#"
version: 2
name: Bad_Name
unknown_key: true
modes:
  allowed: [shadow, nope]
  default: bare
environment:
  fixture_home: ../escape
tests:
  - name: smoke
    run: /absolute/script.sh
    timeout: 42h
    requires: [gui, input-targeted]
    depends_on: [ghost]
    retries:
      max: 5
    on_failure: [bogus]
  - name: smoke
    run: ./tests/smoke.sh
"#,
    )
    .expect("write bad manifest");
    for args in [vec!["validate", "--json"], vec!["plan", "--json"]] {
        let (code, value, stdout, _) = run(&root, &args);
        assert_eq!(code, 2, "{args:?}: {stdout}");
        assert_eq!(value["ok"], false);
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["error_code"], "error");
        let errors = value["errors"].as_array().expect("errors");
        assert!(errors.len() >= 10, "{errors:#?}");
        let primary = value["primary_error_id"].as_str().unwrap();
        assert_eq!(primary, errors[0]["id"].as_str().unwrap());
        for error in errors {
            assert_eq!(error["class"], "user_error");
            assert!(error["code"].as_str().unwrap().starts_with("config."));
            assert!(error["details"]["pointer"].as_str().is_some());
            assert_eq!(error["retry"]["eligible"], false);
            assert_eq!(error["retryable"], false);
        }
        let error_pointers: Vec<&str> = errors
            .iter()
            .map(|error| error["details"]["pointer"].as_str().expect("pointer"))
            .collect();
        let mut sorted_error_pointers = error_pointers.clone();
        sorted_error_pointers.sort();
        assert_eq!(error_pointers, sorted_error_pointers);
        let result = &value["result"];
        if args[0] == "plan" {
            assert_eq!(result["plan_version"], 1);
            assert_eq!(result["plan_hash"], Value::Null);
        } else {
            assert_eq!(result["schema_version"], 1);
            assert_eq!(result["valid"], false);
        }
        let diagnostics = result["diagnostics"].as_array().expect("diagnostics");
        let pointers: Vec<&str> = diagnostics
            .iter()
            .map(|diagnostic| diagnostic["pointer"].as_str().expect("pointer"))
            .collect();
        let mut sorted = pointers.clone();
        sorted.sort();
        assert_eq!(pointers, sorted, "diagnostics must be sorted by pointer");
        let codes: Vec<&str> = diagnostics
            .iter()
            .map(|diagnostic| diagnostic["code"].as_str().expect("code"))
            .collect();
        for expected in [
            "config.manifest_version_unsupported",
            "config.mode_unknown",
            "config.mode_not_allowed",
            "config.manifest_path_escape",
            "config.timeout_out_of_range",
            "config.manifest_schema_invalid",
            "config.dependency_unknown",
            "config.duplicate_test_name",
            "config.retry_policy_invalid",
        ] {
            assert!(codes.contains(&expected), "missing {expected}: {codes:?}");
        }
        assert!(!stdout.contains(&root.to_string_lossy().into_owned()));
    }
    cleanup(&root);
}

#[test]
fn validate_is_deterministic_and_contains_no_host_paths() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("validate-ok");
    write_fixture(&root);
    fs::write(root.join("Stagefile.yaml"), valid_yaml()).expect("manifest");
    let (code, first, stdout_a, _) = run(&root, &["validate", "--json"]);
    let (code_b, second, stdout_b, _) = run(&root, &["validate", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(code_b, 0);
    assert_eq!(stdout_a, stdout_b);
    assert_eq!(first, second);
    assert_eq!(first["ok"], true);
    assert_eq!(first["result"]["valid"], true);
    assert_eq!(first["result"]["diagnostics"], serde_json::json!([]));
    assert_eq!(first["result"]["manifest"]["path"], "Stagefile.yaml");
    assert_eq!(
        first["result"]["manifest"]["sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert!(!stdout_a.contains(&root.to_string_lossy().into_owned()));
    cleanup(&root);
}

#[test]
fn plan_lock_frozen_probe_and_hashing_are_deterministic() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("plan");
    write_fixture(&root);
    fs::write(root.join("Stagefile.yaml"), valid_yaml()).expect("manifest");
    let (code, plan_a, stdout_a, _) = run(&root, &["plan", "--json"]);
    let (_, plan_b, stdout_b, _) = run(&root, &["plan", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(stdout_a, stdout_b);
    assert_eq!(plan_a, plan_b);
    assert_eq!(plan_a["ok"], true);
    let plan = &plan_a["result"];
    assert_eq!(plan["plan_version"], 1);
    let hash = plan["plan_hash"].as_str().expect("plan hash");
    assert!(hash.starts_with("sha256:"));
    assert_eq!(hash.len(), 7 + 64);
    assert_eq!(plan["manifest"]["path"], "Stagefile.yaml");
    assert_eq!(plan["requested"]["modes"], serde_json::json!(["twin"]));
    assert_eq!(plan["requested"]["profile"], "default");
    assert_eq!(plan["lock"]["status"], "missing");
    assert_eq!(plan["environment"]["locale"], "en_US.UTF-8");
    assert_eq!(plan["environment"]["timezone"], "UTC");
    assert_eq!(plan["environment"]["keyboard_layout"], "US");
    assert_eq!(plan["secrets"][0]["env"], "API_TOKEN");
    assert_eq!(plan["secrets"][0]["from"], "host-env");
    assert_eq!(plan["tests"][0]["name"], "smoke");
    assert_eq!(plan["tests"][0]["order"], 1);
    assert_eq!(plan["tests"][0]["timeout_ms"], 120000);
    assert_eq!(plan["tests"][0]["attempts"], 1);
    assert_eq!(plan["matrix"][0]["supported"], true);
    assert_eq!(plan["matrix"][0]["tests"][0]["status"], "runnable");
    assert!(!stdout_a.contains("STAGE_API_TOKEN="));
    assert!(!stdout_a.contains(&root.to_string_lossy().into_owned()));

    let (code, lock_value, _, _) = run(&root, &["lock", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(lock_value["ok"], true);
    assert_eq!(lock_value["result"]["path"], "Stagefile.lock");
    assert_eq!(lock_value["result"]["plan_hash"], hash);
    assert_eq!(lock_value["result"]["lockfile_version"], 1);
    assert_eq!(lock_value["result"]["capability_catalog_version"], "1");
    let lock_file: Value =
        serde_json::from_str(&fs::read_to_string(root.join("Stagefile.lock")).expect("lock file"))
            .expect("lock json");
    assert_eq!(lock_file["plan_hash"], hash);
    assert!(lock_file["files"]["tests/smoke.sh"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert!(lock_file["files"]["fixtures/home"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    let lock_text = fs::read_to_string(root.join("Stagefile.lock")).expect("lock text");
    assert!(!lock_text.contains("STAGE_API_TOKEN="));
    assert!(!lock_text.contains(&root.to_string_lossy().into_owned()));

    let (code, frozen, _, _) = run(&root, &["plan", "--json", "--frozen"]);
    assert_eq!(code, 0);
    assert_eq!(frozen["result"]["lock"]["status"], "current");
    assert_eq!(frozen["result"]["plan_hash"], hash);

    let (code, probed, _, _) = run(&root, &["plan", "--json", "--probe"]);
    assert_eq!(code, 0);
    assert_eq!(probed["result"]["plan_hash"], hash);
    assert_plan_probe_contract(&probed["result"]["probe"]);

    fs::write(root.join("tests/smoke.sh"), "#!/bin/sh\necho changed\n").expect("change script");
    let (code, stale, _, _) = run(&root, &["plan", "--json", "--frozen"]);
    assert_eq!(code, 2);
    assert_eq!(stale["ok"], false);
    assert_eq!(stale["errors"][0]["code"], "config.plan_stale");
    let (code, stale_plan, _, _) = run(&root, &["plan", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(stale_plan["result"]["lock"]["status"], "stale");
    assert_ne!(stale_plan["result"]["plan_hash"], hash);

    fs::write(
        root.join("Stagefile.yaml"),
        valid_yaml().replace(
            "secrets:",
            "profiles:\n  default:\n    golden_home: false\n  alt:\n    golden_home: false\nsecrets:",
        ),
    )
    .expect("profiles manifest");
    let (_, base_profile, _, _) = run(
        &root,
        &["plan", "--mode", "twin", "--profile", "default", "--json"],
    );
    let (_, alt_profile, _, _) = run(
        &root,
        &["plan", "--mode", "twin", "--profile", "alt", "--json"],
    );
    assert_ne!(
        base_profile["result"]["plan_hash"],
        alt_profile["result"]["plan_hash"]
    );
    assert!(alt_profile["result"]["profile"]["name"] == "alt");
    cleanup(&root);
}

#[test]
fn plan_refuses_missing_capabilities_exit_7_and_incompatible_options_exit_2() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("refusals");
    write_fixture(&root);
    fs::write(
        root.join("Stagefile.yaml"),
        r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin, bare]
  default: shadow
tests:
  - name: pointer
    run: ./tests/smoke.sh
    requires: [gui, pointer-input, external-network]
"#,
    )
    .expect("manifest");
    let (code, value, _, _) = run(&root, &["plan", "--mode", "shadow", "--json"]);
    assert_eq!(code, 7);
    assert_eq!(value["ok"], false);
    assert!(value["errors"]
        .as_array()
        .unwrap()
        .iter()
        .all(|error| error["code"] == "capability.missing"));
    let plan = &value["result"];
    assert!(plan["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|refusal| refusal["capability"] == "external-network"));
    assert_eq!(
        plan["capabilities"]["shadow"]["results"]["external-network"]["status"],
        "unprobed"
    );
    assert_eq!(
        plan["capabilities"]["shadow"]["results"]["external-network"]["expected_fidelity"],
        "none"
    );
    assert_eq!(
        plan["capabilities"]["shadow"]["results"]["pointer-input"]["status"],
        "unprobed"
    );
    assert_eq!(
        plan["capabilities"]["shadow"]["results"]["pointer-input"]["expected_fidelity"],
        Value::Null
    );
    assert_eq!(
        plan["capabilities"]["shadow"]["results"]["pointer-input"]["fidelity"],
        Value::Null
    );
    assert!(
        plan["capabilities"]["shadow"]["results"]["pointer-input"]["mechanism"]
            .as_str()
            .unwrap_or_default()
            .contains("in-app adapter")
    );
    assert_eq!(plan["matrix"][0]["tests"][0]["status"], "not_applicable");
    assert_eq!(
        plan["matrix"][0]["tests"][0]["reason"],
        "capability.missing"
    );

    fs::write(
        root.join("Stagefile.yaml"),
        r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin]
  default: shadow
environment:
  display: 1800x1169@120
profiles:
  default:
    golden_home: true
    permissions: [accessibility]
    stage_profile:
      preset: realistic
tests:
  - name: smoke
    run: ./tests/smoke.sh
"#,
    )
    .expect("manifest");
    let (code, value, _, _) = run(&root, &["plan", "--mode", "shadow", "--json"]);
    assert_eq!(code, 2);
    assert!(value["errors"]
        .as_array()
        .unwrap()
        .iter()
        .all(|error| error["code"] == "config.mode_incompatible_option"));
    let refusals = value["result"]["refusals"].as_array().unwrap();
    assert!(refusals.len() >= 2);
    assert!(refusals
        .iter()
        .all(|refusal| refusal["path"] != "/profiles/default/permissions"
            && refusal["path"] != "/environment/display"));

    fs::write(
        root.join("Stagefile.yaml"),
        r#"
version: 1
name: demo
modes:
  allowed: [twin, bare]
  default: twin
tests:
  - name: smoke
    run: ./tests/smoke.sh
"#,
    )
    .expect("bare manifest");
    let (code, base, _, _) = run(&root, &["plan", "--mode", "bare", "--json"]);
    assert_eq!(code, 0);
    let (code, probed, _, _) = run(&root, &["plan", "--mode", "bare", "--probe", "--json"]);
    assert_plan_probe_contract(&probed["result"]["probe"]);
    let probe_modes = probed["result"]["probe"]["modes"]
        .as_array()
        .expect("probe modes");
    let bare_probe = probe_modes
        .iter()
        .find(|mode| mode["mode"] == "bare")
        .expect("bare probe entry");
    assert_eq!(probed["result"]["plan_hash"], base["result"]["plan_hash"]);
    if bare_probe["status"] == "unavailable" {
        assert_eq!(bare_probe["reason_code"], "capability.sip_posture_mismatch");
        assert_eq!(code, 7, "{probed}");
        assert_eq!(probed["ok"], false, "{probed}");
        assert!(probed["errors"]
            .as_array()
            .expect("errors")
            .iter()
            .all(|error| error["code"] == "capability.sip_posture_mismatch"));
    } else {
        assert_eq!(bare_probe["status"], "unprobed", "{probed}");
        assert_eq!(code, 0, "{probed}");
        assert!(probed.get("errors").is_none(), "{probed}");
    }

    let (code, value, _, _) = run(&root, &["plan", "--mode", "nope", "--json"]);
    assert_eq!(code, 2);
    assert_eq!(value["errors"][0]["code"], "config.mode_unknown");
    let (code, value, _, _) = run(&root, &["plan", "--profile", "missing", "--json"]);
    assert_eq!(code, 2);
    assert_eq!(value["errors"][0]["code"], "config.profile_unknown");
    let (code, value, _, _) = run(
        &root,
        &["plan", "--mode", "twin", "--modes", "twin,bare", "--json"],
    );
    assert_eq!(code, 2);
    assert_eq!(value["errors"][0]["code"], "config.option_conflict");
    cleanup(&root);
}

#[test]
fn doctor_json_is_deterministic_read_only_and_redacted() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("doctor");
    let before: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .flat_map(|entry| entry.ok())
        .map(|entry| entry.file_name())
        .collect();
    let (code, first, stdout_a, _) = run(&root, &["doctor", "--json"]);
    let (code_b, second, stdout_b, _) = run(&root, &["doctor", "--json"]);
    assert_eq!(code, 0, "{stdout_a}");
    assert_eq!(code_b, 0);
    assert_eq!(stdout_a, stdout_b);
    assert_eq!(first, second);
    assert_eq!(first["ok"], true);
    assert_eq!(first["operation"], "stage.doctor");
    let result = &first["result"];
    assert_eq!(result["schema_version"], 2);
    assert_eq!(result["kind"], "doctor");
    assert_eq!(result["offline"], false);
    let checks = result["checks"].as_array().expect("checks");
    assert!(!checks.is_empty());
    let ids: Vec<&str> = checks
        .iter()
        .map(|check| check["id"].as_str().unwrap())
        .collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
    assert!(checks.iter().all(|check| check["duration_ms"] == 0));
    assert!(checks
        .iter()
        .any(|check| check["id"] == "contract.error_catalog" && check["status"] == "pass"));
    let modes_check = checks
        .iter()
        .find(|check| check["id"] == "modes.contract")
        .expect("modes.contract");
    for (_, mode_caps) in modes_check["details"]["capabilities"]
        .as_object()
        .expect("capability summary")
    {
        for (capability_id, capability) in mode_caps.as_object().expect("mode capabilities") {
            if capability_id == "full-sip" {
                match capability["status"].as_str().expect("full-sip status") {
                    "available" => {
                        assert_eq!(capability["fidelity"], "native", "{capability}");
                        assert_eq!(
                            capability["observation_source"], "host_probe",
                            "{capability}"
                        );
                    }
                    "unavailable" => {
                        assert_eq!(capability["fidelity"], Value::Null, "{capability}");
                        assert_eq!(
                            capability["observation_source"], "host_probe",
                            "{capability}"
                        );
                        assert!(
                            capability["reason"]
                                .as_str()
                                .is_some_and(|text| !text.is_empty()),
                            "{capability}"
                        );
                    }
                    "unprobed" => {
                        assert_eq!(capability["fidelity"], Value::Null, "{capability}");
                        assert_eq!(
                            capability["observation_source"],
                            Value::Null,
                            "{capability}"
                        );
                        assert_eq!(capability["expected_fidelity"], "native", "{capability}");
                    }
                    other => panic!("unknown full-sip status {other}: {capability}"),
                }
            } else {
                assert_eq!(capability["status"], "unprobed", "{capability}");
            }
        }
    }
    let after: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .flat_map(|entry| entry.ok())
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(before, after, "doctor must not write files");
    let root_text = root.to_string_lossy().into_owned();
    assert!(!stdout_a.contains(&root_text));
    assert!(!stdout_a.contains("/Users/"));

    let (code, value, _, _) = run(&root, &["doctor", "--mode", "bare", "--json"]);
    assert_eq!(code, 7);
    assert_eq!(value["ok"], false);
    let error = &value["errors"][0];
    let check = value["result"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "mode.bare")
        .expect("mode.bare check");
    let bare_status = check["details"]["status"].as_str().expect("bare status");
    let expected_code = if bare_status == "unprobed" {
        "capability.mode_unavailable"
    } else {
        assert_eq!(bare_status, "unavailable", "{check}");
        "capability.sip_posture_mismatch"
    };
    assert_eq!(error["code"], expected_code);
    assert_eq!(error["class"], "capability_failure");
    assert_eq!(error["retryable"], false);
    assert_eq!(error["remediation"]["agent_action"], "escalate_human");
    assert_eq!(error["remediation"]["human_required"], true);
    assert!(!error["remediation"]["steps"].as_array().unwrap().is_empty());
    assert_eq!(check["status"], "fail");
    assert_eq!(check["code"], expected_code);
    assert_eq!(check["remediation"]["agent_action"], "escalate_human");
    assert_eq!(check["remediation"]["steps"], error["remediation"]["steps"]);
    cleanup(&root);
}

#[test]
fn validate_envelope_redacts_host_paths_from_manifest_diagnostics() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("redact");
    let absolute_script = root.join("secret-script.sh");
    fs::write(&absolute_script, "#!/bin/sh\n").expect("script");
    fs::write(
        root.join("Stagefile.yaml"),
        format!(
            "version: 1\nname: demo\ntests:\n  - name: smoke\n    run: {}\n",
            absolute_script.display()
        ),
    )
    .expect("manifest");
    let (code, value, stdout, _) = run(&root, &["validate", "--json"]);
    assert_eq!(code, 2);
    assert_eq!(value["errors"][0]["code"], "config.manifest_path_escape");
    assert_eq!(value["errors"][0]["details"]["pointer"], "/tests/0/run");
    assert!(!stdout.contains(&root.to_string_lossy().into_owned()));
    assert!(!stdout.contains(&absolute_script.to_string_lossy().into_owned()));
    cleanup(&root);
}

#[test]
fn validate_and_plan_accept_explicit_file_path() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("explicit");
    write_fixture(&root);
    let manifest = root.join("CustomStagefile.yaml");
    fs::write(&manifest, valid_yaml()).expect("manifest");
    let (code, value, stdout, _) = run(
        &root,
        &["validate", "--file", "CustomStagefile.yaml", "--json"],
    );
    assert_eq!(code, 0);
    assert_eq!(value["result"]["manifest"]["path"], "CustomStagefile.yaml");
    assert!(!stdout.contains(&root.to_string_lossy().into_owned()));
    let (code, value, _, _) = run(
        &root,
        &[
            "plan",
            "--file",
            "CustomStagefile.yaml",
            "--mode",
            "twin",
            "--json",
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(value["result"]["manifest"]["path"], "CustomStagefile.yaml");
    assert_eq!(value["result"]["overrides"][0]["field"], "file");
    cleanup(&root);
}

#[test]
fn lock_then_frozen_plan_agrees_for_every_override_kind() {
    let _watchdog = stage_test_support::test_watchdog!();
    let yaml = r#"
version: 1
name: demo
modes:
  allowed: [shadow, twin, bare]
  default: twin
profiles:
  default:
    golden_home: false
  alt:
    golden_home: false
environment:
  locale: en_US.UTF-8
  timezone: UTC
  keyboard_layout: US
tests:
  - name: smoke
    run: ./tests/smoke.sh
"#;
    type Case<'a> = (&'a str, Vec<&'a str>, Vec<(&'a str, &'a str)>);
    let cases: Vec<Case<'_>> = vec![
        (
            "mode_flag",
            vec!["lock", "--mode", "bare", "--json"],
            vec![],
        ),
        (
            "mode_env_stage_mode",
            vec!["lock", "--json"],
            vec![("STAGE_MODE", "bare")],
        ),
        (
            "mode_env_stage_modes",
            vec!["lock", "--json"],
            vec![("STAGE_MODES", "twin,bare")],
        ),
        (
            "profile_flag",
            vec!["lock", "--profile", "alt", "--json"],
            vec![],
        ),
        (
            "profile_env",
            vec!["lock", "--json"],
            vec![("STAGE_PROFILE", "alt")],
        ),
        (
            "file_flag",
            vec!["lock", "--file", "Custom.yaml", "--json"],
            vec![],
        ),
        (
            "file_env",
            vec!["lock", "--json"],
            vec![("STAGE_FILE", "Custom.yaml")],
        ),
    ];
    for (name, lock_args, envs) in cases {
        let root = temp_root(&format!("override-{name}"));
        fs::create_dir_all(root.join("tests")).expect("tests");
        fs::write(root.join("tests/smoke.sh"), "#!/bin/sh\nexit 0\n").expect("script");
        fs::write(root.join("Stagefile.yaml"), yaml).expect("manifest");
        fs::write(root.join("Custom.yaml"), yaml).expect("custom manifest");
        let (code, lock_value, stdout, stderr) = run_with_env(&root, &lock_args, &envs);
        assert_eq!(code, 0, "lock {name}: {stdout} {stderr}");
        assert_eq!(lock_value["ok"], true, "lock {name}");
        let mut plan_args = vec!["plan"];
        let lock_args_tail: Vec<&str> = lock_args.iter().skip(1).copied().collect();
        for arg in &lock_args_tail {
            if *arg == "--json" {
                continue;
            }
            plan_args.push(arg);
        }
        plan_args.extend(["--frozen", "--json"]);
        let (code, plan_value, stdout, stderr) = run_with_env(&root, &plan_args, &envs);
        assert_eq!(code, 0, "frozen plan {name}: {stdout} {stderr}");
        assert_eq!(plan_value["ok"], true, "frozen plan {name}");
        assert_eq!(
            plan_value["result"]["plan_hash"], lock_value["result"]["plan_hash"],
            "hash mismatch for {name}"
        );
        cleanup(&root);
    }
}

#[test]
fn json_parse_error_redacts_foreign_path_argument() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("parse-redact");
    let foreign = format!("/{}/{}/secret.yaml", "Users", "foreign-reviewer");
    let output = Command::new(binary())
        .args(["--json", "validate", &foreign])
        .current_dir(&root)
        .env("HOME", &root)
        .env("STAGE_CONFIG", root.join("no-config.toml"))
        .output()
        .expect("run stage");
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value: Value = serde_json::from_str(stdout.trim()).expect("json");
    assert_eq!(value["ok"], false);
    assert_eq!(value["errors"][0]["code"], "config.usage_invalid");
    assert!(!stdout.contains(&foreign), "raw path leaked: {stdout}");
    assert!(
        !stdout.contains("foreign-reviewer"),
        "raw account leaked: {stdout}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains(&foreign),
        "raw path leaked to stderr: {stderr}"
    );
    cleanup(&root);
}

#[test]
fn validate_diagnostics_do_not_echo_foreign_absolute_path() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("diag-redact");
    let foreign = format!("/{}/{}/secret.sh", "Users", "foreign-reviewer");
    fs::write(
        root.join("Stagefile.yaml"),
        format!("version: 1\nname: demo\ntests:\n  - name: smoke\n    run: {foreign}\n"),
    )
    .expect("manifest");
    let (code, value, stdout, _) = run(&root, &["validate", "--json"]);
    assert_eq!(code, 2);
    assert_eq!(value["errors"][0]["code"], "config.manifest_path_escape");
    assert_eq!(value["errors"][0]["details"]["pointer"], "/tests/0/run");
    let message = value["errors"][0]["message"].as_str().expect("message");
    assert!(!message.contains(&foreign));
    assert!(!message.contains("foreign-reviewer"));
    assert!(!stdout.contains(&foreign));
    assert!(!stdout.contains("foreign-reviewer"));
    cleanup(&root);
}

#[test]
fn usage_errors_with_json_use_canonical_envelope_and_exit_2() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("usage");
    let output = Command::new(binary())
        .args(["--json", "plan", "--not-a-flag"])
        .current_dir(&root)
        .env("HOME", &root)
        .output()
        .expect("run stage");
    assert_eq!(output.status.code(), Some(2));
    let value: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(value["ok"], false);
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["error_code"], "error");
    assert_eq!(value["errors"][0]["code"], "config.usage_invalid");
    assert_eq!(value["errors"][0]["class"], "user_error");
    assert_eq!(value["errors"][0]["phase"], "parse");
    cleanup(&root);
}

#[test]
fn plan_mode_metadata_uses_non_default_manifest_environment() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("meta-env");
    write_fixture(&root);
    fs::write(
        root.join("Stagefile.yaml"),
        r#"
version: 1
name: demo
environment:
  locale: fr_FR.UTF-8
  timezone: Asia/Jakarta
  keyboard_layout: FR
tests:
  - name: smoke
    run: ./tests/smoke.sh
"#,
    )
    .expect("manifest");
    let (code, value, _, _) = run(&root, &["plan", "--mode", "twin", "--json"]);
    assert_eq!(code, 0, "{value}");
    assert_eq!(value["result"]["environment"]["locale"], "fr_FR.UTF-8");
    let metadata = &value["result"]["mode_metadata"];
    assert_eq!(metadata["environment"]["locale"], "fr_FR.UTF-8");
    assert_eq!(metadata["environment"]["timezone"], "Asia/Jakarta");
    assert_eq!(metadata["environment"]["keyboard_layout"], "FR");
    cleanup(&root);
}

#[test]
fn doctor_pins_all_v0_check_ids() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("doctor-v0-ids");
    let config_path = root.join("stage.toml");
    fs::write(
        &config_path,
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
evidence = "~/evidence"
[shadow]
enabled = false
"#,
    )
    .expect("config");
    let config_text = config_path.to_string_lossy().into_owned();
    let (code, value, stdout, _) = run_with_env(
        &root,
        &["doctor", "--json"],
        &[("STAGE_CONFIG", &config_text)],
    );
    assert_eq!(code, 0, "{stdout}");
    let ids: Vec<&str> = value["result"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .map(|check| check["id"].as_str().expect("check id"))
        .collect();
    assert_eq!(
        ids,
        [
            "approvals",
            "bare.login_quorum",
            "bare.sip_posture",
            "config",
            "contract.capability_catalog",
            "contract.error_catalog",
            "daemon.health",
            "daemon.logs",
            "daemon.socket",
            "display.probe",
            "events",
            "events.retention",
            "evidence",
            "evidence.cleanup",
            "evidence.free_space",
            "evidence.integrity",
            "evidence.permissions",
            "evidence.staging",
            "guard.restore",
            "helper.install",
            "identity.signing",
            "installer.trust",
            "lease",
            "lockfile",
            "locks.state",
            "mode.capabilities",
            "modes.contract",
            "platform",
            "protected.label_catalog",
            "recovery.state",
            "runs.recent_failed",
            "shadow",
            "sip.posture",
            "stagefile",
            "stages",
            "tcc.grants",
        ]
    );
    cleanup(&root);
}

#[test]
fn doctor_folds_v0_readonly_checks_with_details() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("doctor-v0");
    let config_path = root.join("stage.toml");
    let evidence_root = root.join("evidence");
    fs::create_dir_all(&evidence_root).expect("evidence root");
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
    .expect("config");
    fs::write(
        evidence_root.join("mac.lease.json"),
        r#"{"owner":"agent-a","reason":"doctor test","acquired_at_unix":1,"expires_at_unix":4102444800}"#,
    )
    .expect("lease");
    let config_text = config_path.to_string_lossy().into_owned();
    let (code, value, stdout, _) = run_with_env(
        &root,
        &["doctor", "--json"],
        &[("STAGE_CONFIG", &config_text)],
    );
    assert_eq!(code, 0, "{stdout}");
    assert_eq!(value["ok"], true);
    let checks = value["result"]["checks"].as_array().expect("checks");
    let find = |id: &str| {
        checks
            .iter()
            .find(|check| check["id"] == id)
            .unwrap_or_else(|| panic!("missing check {id}"))
    };
    let shadow = find("shadow");
    assert_eq!(shadow["status"], "pass");
    assert_eq!(shadow["details"]["enabled"], false);
    assert_eq!(shadow["details"]["default_off_safe"], true);
    let lease = find("lease");
    assert_eq!(lease["details"]["held"], true);
    assert_eq!(lease["details"]["state"], "active");
    assert_eq!(lease["details"]["owner"], "agent-a");
    assert_eq!(lease["details"]["reason"], "doctor test");
    assert_eq!(lease["details"]["expires_at_unix"], 4102444800i64);
    let stages = find("stages");
    assert_eq!(stages["details"]["count"], 0);
    assert_eq!(stages["details"]["destroyed"], 0);
    assert!(stages["details"]["concurrency_budget_16gb"].is_object());
    let approvals = find("approvals");
    assert_eq!(approvals["details"]["total"], 0);
    assert_eq!(approvals["details"]["pending"], 0);
    let evidence = find("evidence");
    assert_eq!(evidence["details"]["total"], 0);
    assert_eq!(evidence["details"]["twin"], 0);
    assert_eq!(evidence["details"]["shadow"], 0);
    assert_eq!(evidence["details"]["composite"], 0);
    let events = find("events");
    assert_eq!(events["details"]["count"], 0);
    let daemon = find("daemon.socket");
    assert_eq!(daemon["details"]["present"], false);
    assert_eq!(daemon["status"], "warn");
    assert!(!stdout.contains(&root.to_string_lossy().into_owned()));
    cleanup(&root);
}

#[test]
fn config_load_failure_is_canonical_error_and_redacts_config_path() {
    let root = temp_root("bad-config");
    let bad = root.join("bad.toml");
    fs::write(&bad, "not = [valid toml").expect("bad config");
    let bad_text = bad.to_string_lossy().into_owned();
    let (code, value, stdout, stderr) =
        run_with_env(&root, &["modes", "--json"], &[("STAGE_CONFIG", &bad_text)]);
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    assert_eq!(value["ok"], false);
    assert_eq!(value["errors"][0]["code"], "config.invalid_toml");
    assert_eq!(value["errors"][0]["class"], "user_error");
    assert!(
        !stdout.contains(&bad_text),
        "raw config path leaked: {stdout}"
    );
    assert!(
        !stderr.contains(&bad_text),
        "raw config path leaked: {stderr}"
    );
    cleanup(&root);
}

#[test]
fn explicit_config_controls_cli_redactor_for_doctor_output() {
    let root = temp_root("config-redactor");
    let evidence = root.join("configured-evidence");
    fs::create_dir_all(&evidence).expect("evidence");
    let secret_path = root.join("configured-secret.txt");
    let secret = "cli-config-secret-canary-98765";
    fs::write(&secret_path, format!("{secret}\n")).expect("secret");
    let config_path = root.join("configured.toml");
    fs::write(
        &config_path,
        format!(
            "[mac]\nssh_host = \"lab-host\"\nvnc_host = \"192.0.2.10\"\nvnc_port = 5900\nconsole_user = \"configured-console\"\nlab_dir = \"dev/stage-lab\"\n[stage]\nname = \"demo\"\naccount = \"configured-stage\"\nuid = 502\nsecret_file = \"{}\"\nshared = \"/Users/Shared/demo-lab\"\nevidence = \"{}\"\n[shadow]\nenabled = false\n",
            secret_path.display(),
            evidence.display()
        ),
    )
    .expect("config");
    fs::write(
        evidence.join("mac.lease.json"),
        r#"{"owner":"configured-console","reason":"cli-config-secret-canary-98765","acquired_at_unix":1,"expires_at_unix":4102444800}"#,
    )
    .expect("lease");
    let config_text = config_path.to_string_lossy().into_owned();
    let (code, value, stdout, stderr) = run(
        &root,
        &["--config", &config_text, "doctor", "--offline", "--json"],
    );
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let lease = value["result"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == "lease")
        .expect("lease check");
    assert_eq!(lease["details"]["held"], true);
    for forbidden in ["configured-console", "configured-stage", secret] {
        assert!(
            !stdout.contains(forbidden),
            "config redactor leaked {forbidden}: {stdout}"
        );
    }
    assert!(stdout.contains("<USER>"), "{stdout}");
    assert!(stdout.contains("<REDACTED>"), "{stdout}");
    cleanup(&root);
}

#[test]
fn existing_v0_profile_commands_still_work() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("v0");
    let output = Command::new(binary())
        .args(["--json", "profile", "catalog"])
        .current_dir(&root)
        .env("HOME", &root)
        .env("STAGE_CONFIG", root.join("config/stage.toml"))
        .output()
        .expect("run stage");
    assert_eq!(output.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert!(value.as_array().is_some_and(|items| !items.is_empty()));
    cleanup(&root);
}

fn write_fake_remote_tools(root: &Path) -> (PathBuf, PathBuf, String) {
    use std::os::unix::fs::PermissionsExt;
    let bin = root.join("fake-bin");
    fs::create_dir_all(&bin).expect("fake bin");
    let log = root.join("remote-calls.log");
    fs::write(
        bin.join("ssh"),
        r#"#!/bin/sh
printf 'ssh %s\n' "$*" >> "$STAGE_FAKE_REMOTE_LOG"
IFS= read -r input || input=""
case "$input" in
  "set +e"*) printf 'volume=\naudio_out=\naudio_in=\nkey_mapping=\ntrackpad_driver=\nkeyboard_backlight=\nstage_display_assertions=\n~brightness_millinits=\n' ;;
  *"stage-session"*) printf '0\n' ;;
  *"report "*) printf '{"windows":0,"problems":[],"console_input_windows":0,"verdict":"clean"}\n' ;;
  *"snap "*) printf '{"ok":true}\n' ;;
  *"diff "*) printf '{"changes":[]}\n' ;;
  *"watch-alive"*) printf '1\n' ;;
  *) printf '' ;;
esac
exit 0
"#,
    )
    .expect("fake ssh");
    fs::write(
        bin.join("osascript"),
        r#"#!/bin/sh
printf 'osascript %s\n' "$*" >> "$STAGE_FAKE_REMOTE_LOG"
printf '0\n'
"#,
    )
    .expect("fake osascript");
    for name in ["ssh", "osascript"] {
        let path = bin.join(name);
        let mut permissions = fs::metadata(&path).expect("metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&path, permissions).expect("chmod fake tool");
    }
    let path_value = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    (bin, log.clone(), path_value)
}

const REMOTE_CONTROLLER_CONFIG: &str = r#"
[mac]
ssh_host = "labhost"
vnc_host = "127.0.0.1"
vnc_port = 5900
console_user = "consoleuser"
lab_dir = "dev/stage-lab"

[stage]
name = "demo"
account = "stageaccount"
uid = 502
secret_file = "~/.secret"
shared = "/Users/Shared/stage"
evidence = "~/.stage/evidence"
"#;

const LOCAL_V2_CONFIG: &str = r#"
[stage]
name = "demo"
account = "stageaccount"
uid = 502
secret_file = "~/.secret"
shared = "/Users/Shared/stage"
evidence = "~/.stage/evidence"
"#;

#[test]
fn v0_style_config_routes_lifecycle_commands_to_v0_without_a_daemon() {
    let root = temp_root("v0-routing");
    let (_bin, log, path_value) = write_fake_remote_tools(&root);
    let config = root.join("stage.toml");
    fs::write(&config, REMOTE_CONTROLLER_CONFIG).unwrap();
    let config_text = config.to_string_lossy().into_owned();
    let log_text = log.to_string_lossy().into_owned();
    let envs = vec![
        ("STAGE_CONFIG", config_text.as_str()),
        ("PATH", path_value.as_str()),
        ("STAGE_FAKE_REMOTE_LOG", log_text.as_str()),
    ];

    let (status_code, status_value, status_stdout, status_stderr) =
        run_with_env(&root, &["status", "--json"], &envs);
    assert_eq!(status_code, 0, "{status_stdout} {status_stderr}");
    assert_eq!(status_value["stage"], "demo", "{status_value}");

    let (exec_code, exec_value, exec_stdout, exec_stderr) =
        run_with_env(&root, &["exec", "--json", "--", "echo hi"], &envs);
    assert_eq!(exec_code, 0, "{exec_stdout} {exec_stderr}");
    assert_eq!(exec_value["ok"], true, "{exec_value}");

    let (down_code, down_value, down_stdout, down_stderr) =
        run_with_env(&root, &["down", "--json"], &envs);
    assert_eq!(down_code, 0, "{down_stdout} {down_stderr}");
    assert!(down_value["before"].is_object(), "{down_value}");

    let (up_code, _up_value, up_stdout, up_stderr) = run_with_env(&root, &["up", "--json"], &envs);
    assert_ne!(
        up_code, 2,
        "up must route to v0, not a config error: {up_stdout} {up_stderr}"
    );

    let calls = fs::read_to_string(&log).expect("remote calls log");
    assert!(calls.contains("ssh -o BatchMode=yes labhost"), "{calls}");
    assert!(
        !calls.contains("osascript"),
        "remote-controller v0 must not call osascript locally: {calls}"
    );
    cleanup(&root);
}

#[test]
fn local_v2_config_without_daemon_returns_daemon_unavailable_and_never_runs_remote_tools() {
    let root = temp_root("local-v2-routing");
    let (_bin, log, path_value) = write_fake_remote_tools(&root);
    let config = root.join("stage.toml");
    fs::write(&config, LOCAL_V2_CONFIG).unwrap();
    let config_text = config.to_string_lossy().into_owned();
    let log_text = log.to_string_lossy().into_owned();
    let envs = vec![
        ("STAGE_CONFIG", config_text.as_str()),
        ("PATH", path_value.as_str()),
        ("STAGE_FAKE_REMOTE_LOG", log_text.as_str()),
    ];
    for args in [
        vec!["up", "--json"],
        vec!["down", "--json"],
        vec!["exec", "--json", "--", "echo hi"],
        vec!["status", "--json"],
    ] {
        let (code, value, stdout, stderr) = run_with_env(&root, &args, &envs);
        assert_eq!(code, 6, "{args:?}: {stdout} {stderr}");
        assert_eq!(value["ok"], false, "{args:?}: {value}");
        assert_eq!(
            value["errors"][0]["code"], "daemon.unavailable",
            "{args:?}: {value}"
        );
    }
    assert!(
        !log.exists() || fs::read_to_string(&log).unwrap().trim().is_empty(),
        "local v2 missing daemon must never spawn ssh/osascript"
    );

    // A removed/unknown legacy flag is not a topology selector: only ssh_host presence is.
    let legacy = LOCAL_V2_CONFIG.replace(
        "evidence = \"~/.stage/evidence\"",
        "evidence = \"~/.stage/evidence\"\nlegacy_v0 = true",
    );
    fs::write(&config, legacy).unwrap();
    let (code, value, stdout, stderr) = run_with_env(&root, &["down", "--json"], &envs);
    assert_eq!(code, 6, "{stdout} {stderr}");
    assert_eq!(value["errors"][0]["code"], "daemon.unavailable", "{value}");
    assert!(!log.exists() || fs::read_to_string(&log).unwrap().trim().is_empty());
    cleanup(&root);
}

#[test]
fn remote_controller_config_rejects_local_daemon_only_commands_with_config_conflict() {
    let root = temp_root("remote-daemon-conflict");
    let (_bin, log, path_value) = write_fake_remote_tools(&root);
    let config = root.join("stage.toml");
    fs::write(&config, REMOTE_CONTROLLER_CONFIG).unwrap();
    let config_text = config.to_string_lossy().into_owned();
    let log_text = log.to_string_lossy().into_owned();
    let envs = vec![
        ("STAGE_CONFIG", config_text.as_str()),
        ("PATH", path_value.as_str()),
        ("STAGE_FAKE_REMOTE_LOG", log_text.as_str()),
    ];
    for args in [vec!["runs", "list", "--json"], vec!["logs", "--json"]] {
        let (code, value, stdout, stderr) = run_with_env(&root, &args, &envs);
        assert_eq!(code, 2, "{args:?}: {stdout} {stderr}");
        assert_eq!(value["ok"], false, "{args:?}: {value}");
        assert_eq!(
            value["errors"][0]["code"], "config.option_conflict",
            "{args:?}: {value}"
        );
    }
    assert!(!log.exists() || fs::read_to_string(&log).unwrap().trim().is_empty());
    let tracker = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/plan/legacy-v0-removal.md"),
    )
    .unwrap();
    assert!(tracker.contains("console-session-invocation"));
    assert!(tracker.contains("after v2 lab acceptance"));
    cleanup(&root);
}

#[test]
fn doctor_treats_health_snapshot_older_than_two_cadences_as_not_checked() {
    let root = temp_root("stale-health");
    let state_dir = root.join("state/stage");
    fs::create_dir_all(&state_dir).expect("state dir");
    let stale_health = state_dir.join("health.json");
    fs::write(
        &stale_health,
        r#"{"schema_version":1,"status":"ok","health_cadence_ms":50,"stale_after_ms":100,"refreshed_at_unix_ms":1}"#,
    )
    .expect("health");
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
    fs::File::options()
        .write(true)
        .open(&stale_health)
        .and_then(|file| file.set_modified(old))
        .expect("age health.json");
    let (code, value, stdout, stderr) = run(
        &root,
        &[
            "--config",
            &root.join("config/stage.toml").to_string_lossy(),
            "doctor",
            "--offline",
            "--json",
        ],
    );
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let check = value["result"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == "daemon.health")
        .expect("daemon.health check");
    assert_eq!(check["status"], "not_checked", "{check}");
    assert!(
        check["message"].as_str().unwrap_or("").contains("stale"),
        "{check}"
    );
    assert_eq!(check["details"]["stale"], true, "{check}");
    cleanup(&root);
}

#[test]
fn doctor_keeps_a_stale_unhealthy_health_snapshot_as_a_failure() {
    let root = temp_root("stale-unhealthy");
    let state_dir = root.join("state/stage");
    fs::create_dir_all(&state_dir).expect("state dir");
    let stale_health = state_dir.join("health.json");
    fs::write(
        &stale_health,
        r#"{"schema_version":1,"status":"unhealthy","reason":"lock unreadable","health_cadence_ms":50,"stale_after_ms":100,"refreshed_at_unix_ms":1}"#,
    )
    .expect("health");
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
    fs::File::options()
        .write(true)
        .open(&stale_health)
        .and_then(|file| file.set_modified(old))
        .expect("age health.json");
    let (code, value, stdout, stderr) = run(
        &root,
        &[
            "--config",
            &root.join("config/stage.toml").to_string_lossy(),
            "doctor",
            "--offline",
            "--json",
        ],
    );
    assert_ne!(
        code, 0,
        "a failed check must fail doctor: stdout={stdout} stderr={stderr}"
    );
    let check = value["result"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["id"] == "daemon.health")
        .expect("daemon.health check");
    assert_eq!(check["status"], "fail", "{check}");
    assert!(
        check["message"].as_str().unwrap_or("").contains("stale"),
        "{check}"
    );
    assert_eq!(check["details"]["stale"], true, "{check}");
    cleanup(&root);
}

#[test]
fn offline_doctor_inspects_runtime_locks_instead_of_trusting_fresh_ok_health() {
    let root = temp_root("offline-locks");
    let state_dir = root.join("state/stage");
    fs::create_dir_all(&state_dir).expect("state dir");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis();
    fs::write(
        state_dir.join("health.json"),
        format!(
            r#"{{"schema_version":1,"status":"ok","health_cadence_ms":600000,"stale_after_ms":1200000,"refreshed_at_unix_ms":{now_ms},"locks_ok":true}}"#
        ),
    )
    .expect("health");
    let locks = root.runtime_dir().join("stage/locks");
    fs::create_dir_all(&locks).expect("locks dir");
    fs::write(
        locks.join("stage-demo.lock"),
        r#"{"schema_version":1,"name":"stage-demo","owner":"owner:op","op_id":"op-1","pid":1,"acquired_at_unix":1}"#,
    )
    .expect("lock");
    let (_code, value, stdout, stderr) = run(
        &root,
        &[
            "--config",
            &root.join("config/stage.toml").to_string_lossy(),
            "doctor",
            "--offline",
            "--json",
        ],
    );
    let checks = value["result"]["checks"]
        .as_array()
        .unwrap_or_else(|| panic!("checks missing: {stdout} {stderr}"));
    let health = checks
        .iter()
        .find(|check| check["id"] == "daemon.health")
        .expect("daemon.health");
    assert_eq!(health["status"], "pass", "{health}");
    let locks_check = checks
        .iter()
        .find(|check| check["id"] == "locks.state")
        .expect("offline doctor must report locks.state itself");
    assert_eq!(locks_check["status"], "fail", "{locks_check}");
    assert!(
        locks_check["message"]
            .as_str()
            .is_some_and(|message| message.contains("stage-demo.lock")),
        "{locks_check}"
    );
    cleanup(&root);
}

#[test]
fn broken_stagefile_fails_commands_that_do_not_own_the_manifest() {
    let root = temp_root("init-broken-manifest");
    fs::write(root.join("Stagefile.yaml"), "version: [unterminated\n").expect("manifest");
    let (code, value, stdout, _) = run(&root, &["status", "--json"]);
    assert_ne!(code, 0, "{stdout}");
    assert_eq!(value["ok"], false, "{stdout}");
    let code_text = value["errors"][0]["code"].as_str().unwrap_or("");
    assert!(code_text.starts_with("config."), "{stdout}");
    cleanup(&root);
}

#[test]
fn read_only_commands_work_on_a_fresh_install_without_any_config() {
    let root = stage_test_support::short_temp_root().expect("short temp root");
    let output = Command::new(binary())
        .args(["--json", "modes"])
        .current_dir(&root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &root)
        .env("XDG_RUNTIME_DIR", root.runtime_dir())
        .output()
        .expect("run stage");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let json: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("stdout is not JSON ({error}): {stdout}\nstderr: {stderr}"));
    assert_eq!(output.status.code(), Some(0), "{json}\n{stderr}");
    assert_eq!(json["ok"], true, "{json}");
}

#[test]
fn a_named_but_missing_config_is_an_error_not_a_fresh_install() {
    let root = stage_test_support::short_temp_root().expect("short temp root");
    let missing = root.join("typo.toml");
    let output = Command::new(binary())
        .args(["--json", "modes"])
        .current_dir(&root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &root)
        .env("XDG_RUNTIME_DIR", root.runtime_dir())
        .env("STAGE_CONFIG", &missing)
        .output()
        .expect("run stage");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let json: Value = serde_json::from_str(stdout.trim()).expect("json envelope");
    assert_ne!(output.status.code(), Some(0), "{json}");
    assert_eq!(json["ok"], false, "{json}");
    assert!(
        json["error"]
            .as_str()
            .is_some_and(|text| text.contains("typo.toml") || text.contains("<TMP>")),
        "{json}"
    );
}
