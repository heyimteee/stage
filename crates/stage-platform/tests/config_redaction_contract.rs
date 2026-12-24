#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use stage_core::config::{Config, Mac, ShadowConfig, Stage};
use stage_platform::config::redactor_for_config;
use std::fs;
use std::path::PathBuf;

struct TempRoot(PathBuf);

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ignored = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn config_redactor_loads_configured_identities_and_secret_contents() {
    let root = std::env::temp_dir().join(format!(
        "stage-config-redact-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    let root = TempRoot(root);
    let secret_path = root.0.join("secret.txt");
    let secret = "configured-secret-0123456789";
    fs::write(&secret_path, format!("{secret}\n")).unwrap();
    let evidence = root.0.join("evidence").display().to_string();
    let cfg = Config {
        mac: Mac {
            ssh_host: String::from("lab-host"),
            vnc_host: String::from("192.0.2.10"),
            vnc_port: 5900,
            console_user: String::from("console-fixture"),
            lab_dir: String::from("dev/stage-lab"),
        },
        stage: Stage {
            name: String::from("demo"),
            account: String::from("stage-fixture"),
            uid: 502,
            secret_file: secret_path.display().to_string(),
            shared: format!("/{}/Shared/{}", "Users", "demo-lab"),
            evidence: evidence.clone(),
            idle_down_minutes: None,
        },
        shadow: ShadowConfig::default(),
    };
    let redactor = redactor_for_config(&cfg);
    let console_home = format!("/{}/{}", "Users", "console-fixture");
    let stage_home = format!("/{}/{}", "Users", "stage-fixture");
    let input = format!(
        "console-fixture stage-fixture {console_home}/docs {stage_home}/home {evidence}/runs secret={secret}"
    );
    let scrubbed = redactor.scrub_str(&input);
    for forbidden in [
        "console-fixture",
        "stage-fixture",
        &console_home,
        &stage_home,
        &evidence,
        secret,
    ] {
        assert!(
            !scrubbed.contains(forbidden),
            "config redactor leaked {forbidden}: {scrubbed}"
        );
    }
    assert!(scrubbed.contains("<HOME>"), "{scrubbed}");
    assert!(scrubbed.contains("<USER>"), "{scrubbed}");
    assert!(scrubbed.contains("<REDACTED>"), "{scrubbed}");
}
