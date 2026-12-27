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
        local: stage_core::config::Local::default(),
        mac: Mac {
            ssh_host: Some(String::from("lab-host")),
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
            helper_bin: None,
            viewerd_bin: None,
            panel_probe: None,
            golden_home_tag: None,
            profile_hash: None,
            prelogin_disable_labels: Vec::new(),
            viewer_grace_ms: None,
            install_layout: None,
        },
        shadow: ShadowConfig::default(),
    };
    let redactor = redactor_for_config(&cfg).unwrap();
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

fn plain_config(secret_file: String, evidence: String) -> Config {
    Config {
        local: stage_core::config::Local::default(),
        mac: Mac {
            ssh_host: Some(String::from("lab-host")),
            vnc_host: String::from("192.0.2.10"),
            vnc_port: 5900,
            console_user: String::from("console-fixture"),
            lab_dir: String::from("dev/stage-lab"),
        },
        stage: Stage {
            name: String::from("demo"),
            account: String::from("stage-fixture"),
            uid: 502,
            secret_file,
            shared: format!("/{}/Shared/{}", "Users", "demo-lab"),
            evidence,
            idle_down_minutes: None,
            helper_bin: None,
            viewerd_bin: None,
            panel_probe: None,
            golden_home_tag: None,
            profile_hash: None,
            prelogin_disable_labels: Vec::new(),
            viewer_grace_ms: None,
            install_layout: None,
        },
        shadow: ShadowConfig::default(),
    }
}

#[test]
fn unreadable_configured_secret_file_is_an_error_but_a_missing_one_is_not() {
    let root = std::env::temp_dir().join(format!(
        "stage-config-secret-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    let root = TempRoot(root);
    let evidence = root.0.join("evidence").display().to_string();
    // Exists but cannot be read as a file: a directory stands in for any read failure.
    let unreadable = root.0.join("secret-dir");
    fs::create_dir_all(&unreadable).unwrap();
    let error = redactor_for_config(&plain_config(
        unreadable.display().to_string(),
        evidence.clone(),
    ))
    .unwrap_err();
    assert!(error.message.contains("unreadable"), "{}", error.message);
    // Not provisioned yet: no secret to redact, not a failure.
    let missing = root.0.join("not-created");
    redactor_for_config(&plain_config(missing.display().to_string(), evidence)).unwrap();
}

#[test]
fn manifest_secret_values_fail_on_unreadable_files_and_non_unicode_env_but_skip_absent_ones() {
    use stage_core::stagefile::schema::SecretRef;
    use stage_platform::config::manifest_secret_values;
    use std::collections::BTreeMap;
    use std::env::VarError;
    use std::ffi::OsString;

    let root = stage_test_support::ShortTempRoot::new().unwrap();
    let dir = root.path().join("secret-dir");
    fs::create_dir_all(&dir).unwrap();
    let present = root.path().join("present.txt");
    fs::write(&present, "file-secret-value\n").unwrap();

    let file_ref = |path: &std::path::Path| SecretRef::File {
        path: path.display().to_string(),
        mode: None,
    };
    let env_ref = |name: &str| SecretRef::HostEnv {
        name: name.to_owned(),
    };
    let lookup = |name: &str| match name {
        "SET" => Ok(String::from("env-secret-value")),
        "BAD" => Err(VarError::NotUnicode(OsString::from("x"))),
        _ => Err(VarError::NotPresent),
    };

    // Present, unset and not-yet-provisioned secrets resolve; absent ones contribute nothing.
    let mut ok = BTreeMap::new();
    ok.insert(String::from("A"), file_ref(&present));
    ok.insert(String::from("B"), file_ref(&root.path().join("missing")));
    ok.insert(String::from("C"), env_ref("SET"));
    ok.insert(String::from("D"), env_ref("UNSET"));
    let values = manifest_secret_values(&ok, root.path(), &lookup).unwrap();
    assert_eq!(values, vec!["file-secret-value", "env-secret-value"]);

    // Exists but cannot be read as a file: error, never a weaker redactor.
    let mut unreadable = BTreeMap::new();
    unreadable.insert(String::from("A"), file_ref(&dir));
    let error = manifest_secret_values(&unreadable, root.path(), &lookup).unwrap_err();
    assert!(error.message.contains("unreadable"), "{}", error.message);

    let mut non_unicode = BTreeMap::new();
    non_unicode.insert(String::from("A"), env_ref("BAD"));
    let error = manifest_secret_values(&non_unicode, root.path(), &lookup).unwrap_err();
    assert!(error.message.contains("Unicode"), "{}", error.message);
}

#[test]
fn only_an_unnamed_missing_default_config_is_a_fresh_install() {
    use stage_platform::config::load_optional_from_sources;
    let root = stage_test_support::ShortTempRoot::new().unwrap();
    let missing = root.path().join("missing.toml");
    let default_missing = root.path().join("default-missing.toml");

    // Neither flag nor environment names a path and the default is absent: fresh install.
    assert!(load_optional_from_sources(None, None, &default_missing)
        .unwrap()
        .is_none());

    // A flag naming a missing file is an error, never a fresh install.
    let error = load_optional_from_sources(Some(&missing), None, &default_missing).unwrap_err();
    assert!(error.message.contains("missing.toml"), "{}", error.message);

    // So is a STAGE_CONFIG naming a missing file (a typo must not silently weaken redaction).
    let error =
        load_optional_from_sources(None, Some(missing.clone()), &default_missing).unwrap_err();
    assert!(error.message.contains("missing.toml"), "{}", error.message);

    // The flag wins over the environment, and an existing default is loaded (and its errors
    // reported), not skipped.
    let broken_default = root.path().join("broken-default.toml");
    fs::write(&broken_default, "not = [valid").unwrap();
    assert!(load_optional_from_sources(None, None, &broken_default).is_err());
}

/// An unreadable config file is an I/O error naming the operation and file, not invalid TOML.
#[cfg(unix)]
#[test]
fn an_unreadable_config_is_an_io_error_not_invalid_toml() {
    use std::os::unix::fs::PermissionsExt;
    let root = stage_test_support::ShortTempRoot::new().unwrap();
    let path = root.path().join("stage.toml");
    fs::write(&path, "[stage]\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let result = stage_platform::config::load_with_redactor(Some(&path));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let error = result.err().unwrap();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::HostIoError,
        "{}",
        error.message
    );
    assert!(
        error.message.starts_with("read stage config ") && error.message.contains("stage.toml"),
        "{}",
        error.message
    );
}

/// A config named by `--config`/`STAGE_CONFIG` that does not exist is a config error about
/// the path (`config.not_initialized`), not a host I/O or permissions problem.
#[test]
fn a_missing_named_config_is_not_initialized_not_an_io_error() {
    let root = stage_test_support::ShortTempRoot::new().unwrap();
    let path = root.path().join("absent.toml");
    let error = stage_platform::config::load_with_redactor(Some(&path))
        .err()
        .unwrap();
    assert_eq!(
        error.code,
        stage_core::error::ErrorCode::ConfigNotInitialized,
        "{}",
        error.message
    );
    assert!(error.message.contains("absent.toml"), "{}", error.message);
}

#[test]
fn local_topology_with_no_hostnames_scrubs_nothing_extra() -> Result<(), Box<dyn std::error::Error>>
{
    let root =
        TempRoot(std::env::temp_dir().join(format!("stage-config-hosts-{}", std::process::id())));
    fs::create_dir_all(&root.0)?;
    let mut cfg = plain_config(
        root.0.join("absent-secret").display().to_string(),
        root.0.join("evidence").display().to_string(),
    );
    cfg.mac.ssh_host = None;
    cfg.mac.vnc_host = String::new();
    let text = "stage is ready on the local topology: 12 steps";
    assert_eq!(redactor_for_config(&cfg)?.scrub_str(text), text);
    // A configured host is still scrubbed.
    cfg.mac.ssh_host = Some(String::from("lab-host"));
    let scrubbed = redactor_for_config(&cfg)?.scrub_str("connect lab-host now");
    assert!(!scrubbed.contains("lab-host"), "{scrubbed}");
    Ok(())
}

#[test]
fn empty_console_user_and_stage_account_do_not_break_generic_home_redaction(
) -> Result<(), Box<dyn std::error::Error>> {
    let root = TempRoot(
        std::env::temp_dir().join(format!("stage-config-empty-users-{}", std::process::id())),
    );
    fs::create_dir_all(&root.0)?;
    let mut cfg = plain_config(
        root.0.join("absent-secret").display().to_string(),
        root.0.join("evidence").display().to_string(),
    );
    cfg.mac = stage_core::config::Mac::default();
    cfg.stage.account = String::new();
    let sample = format!(
        "{}/alice/docs by alice",
        stage_core::helper::MACOS_USERS_ROOT
    );
    let scrubbed = redactor_for_config(&cfg)?.scrub_str(&sample);
    assert_eq!(scrubbed, "<HOME>/docs by <USER>");
    assert!(!scrubbed.contains("alice"), "{scrubbed}");
    Ok(())
}
