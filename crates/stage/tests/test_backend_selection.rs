#![cfg_attr(
    all(test, not(feature = "fake-backend")),
    expect(
        clippy::unwrap_used,
        clippy::panic,
        reason = "integration test helpers unwrap temporary files and panic on fixture expectations"
    )
)]
#![cfg(not(feature = "fake-backend"))]

use serde_json::Value;
use std::fs;
use std::process::Command;

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    let root = stage_test_support::short_temp_root().unwrap();
    fs::create_dir_all(root.join("project/tests")).unwrap();
    fs::create_dir_all(root.join("xdg/home")).unwrap();
    fs::create_dir_all(root.join("xdg/config")).unwrap();
    fs::write(
        root.join("xdg/config/stage.toml"),
        format!(
            "[mac]\nssh_host = \"lab-host\"\nvnc_host = \"192.0.2.10\"\nvnc_port = 5900\nconsole_user = \"console-user\"\nlab_dir = \"dev/stage-lab\"\n[stage]\nname = \"demo\"\naccount = \"stage-user\"\nuid = 502\nsecret_file = \"~/.secret\"\nshared = \"/Users/Shared/demo-lab\"\nevidence = \"{}\"\n[shadow]\nenabled = false\n",
            root.join("xdg/data/stage/evidence").display()
        ),
    )
    .unwrap();
    fs::write(
        root.join("project/Stagefile.yaml"),
        "version: 1\nname: demo\nmodes:\n  allowed: [twin]\n  default: twin\ntests:\n  - name: smoke\n    run: ./tests/smoke.sh\n    timeout: 10s\n",
    )
    .unwrap();
    let script = root.join("project/tests/smoke.sh");
    fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    root
}

fn run(root: &stage_test_support::ShortTempRoot, args: &[&str]) -> (i32, Value, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_stage"))
        .args(args)
        .current_dir(root.join("project"))
        .env("HOME", root.join("xdg/home"))
        .env("XDG_CONFIG_HOME", root.join("xdg/config"))
        .env("XDG_STATE_HOME", root.join("xdg/state"))
        .env("XDG_DATA_HOME", root.join("xdg/data"))
        .env("XDG_CACHE_HOME", root.join("xdg/cache"))
        .env("XDG_RUNTIME_DIR", root.runtime_dir())
        .env("STAGE_CONFIG", root.join("xdg/config/stage.toml"))
        .env_remove("STAGE_FILE")
        .env_remove("STAGE_MODE")
        .env_remove("STAGE_HOME")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let value: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("stdout not JSON ({error}): {stdout}\nstderr: {stderr}"));
    (output.status.code().unwrap_or(-1), value, stdout, stderr)
}

#[cfg(not(feature = "fake-backend"))]
#[test]
fn stage_test_fails_closed_without_an_explicit_compiled_backend() {
    let _watchdog = stage_test_support::test_watchdog!();
    let root = temp_root("fail-closed");
    for args in [
        vec!["test", "--mode", "twin", "--json"],
        vec!["test", "--mode", "twin", "--backend", "fake", "--json"],
        vec!["test", "--mode", "twin", "--backend", "bogus", "--json"],
    ] {
        let (code, value, stdout, stderr) = run(&root, &args);
        assert_eq!(code, 7, "args={args:?} stdout={stdout} stderr={stderr}");
        assert_eq!(value["ok"], false);
        assert_eq!(value["operation"], "stage.test");
        assert_eq!(value["errors"][0]["code"], "capability.mode_unavailable");
        assert_eq!(value["errors"][0]["class"], "capability_failure");
        assert_eq!(value["cleanup"]["status"], "not_required");
        assert_eq!(value["partial_state"]["present"], false);
        let evidence = root.join("xdg/data/stage/evidence");
        assert!(!evidence.join("runs").exists(), "args={args:?}");
        assert!(!evidence.join("staging").exists(), "args={args:?}");
        assert!(!evidence.join("host.lease.json").exists(), "args={args:?}");
        assert!(
            !root.runtime_dir().join("stage/locks").exists(),
            "args={args:?}"
        );
        assert!(
            !root.join("xdg/state/stage/journal.jsonl").exists(),
            "args={args:?}"
        );
    }
    let _ignored = fs::remove_dir_all(&root);
}
