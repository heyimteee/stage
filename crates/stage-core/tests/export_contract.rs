#[cfg(test)]
mod tests {
    use serde_json::Value;
    use stage_core::approvals::approvals_path;
    use stage_core::events::events_path;
    use stage_core::export::{
        build_export_bundle, build_export_bundle_with_identity, write_export_bundle,
    };
    use stage_core::lease::lease_path;
    use stage_core::redact::{ObservedIdentities, Redactor};
    use stage_core::registry::registry_path;
    use stage_core::Config;
    use std::path::{Path, PathBuf};

    fn redactor() -> Redactor {
        Redactor::for_single_user("alice", "/Users/alice").expect("redactor")
    }

    use serde_json::json;
    use stage_core::approvals::{create_request, ApprovalKind};
    use stage_core::events::{append_event, EventCategory};
    use stage_core::lease::acquire;
    use stage_core::profile::{preset_profile, Preset, StageKind};
    use stage_core::registry::register_stage;

    fn cfg_with_root(root: &Path) -> Config {
        Config {
            mac: stage_core::config::Mac {
                ssh_host: Some(String::from("macbook")),
                vnc_host: String::from("127.0.0.1"),
                vnc_port: 5900,
                console_user: String::from("alice"),
                lab_dir: String::from("dev/stage-lab"),
            },
            local: stage_core::config::Local::default(),
            stage: stage_core::config::Stage {
                name: String::from("glance"),
                account: String::from("glance-stage"),
                uid: 502,
                secret_file: String::from("~/.secret"),
                shared: String::from("/Users/Shared/glance-lab"),
                evidence: root.to_string_lossy().into_owned(),
                idle_down_minutes: None,
                helper_bin: None,
                viewerd_bin: None,
                spawn_gate: None,
                panel_probe: None,
                golden_home_tag: None,
                profile_hash: None,
                prelogin_disable_labels: Vec::new(),
                viewer_grace_ms: None,
                install_layout: None,
            },
            shadow: stage_core::config::ShadowConfig::default(),
        }
    }

    fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
        stage_test_support::short_temp_root().expect("short temp root")
    }

    fn test_redactor() -> Redactor {
        Redactor::new(
            vec![format!("/{}/{}", "Users", "alice")],
            vec![String::from("alice"), String::from("glance-stage")],
        )
        .expect("redactor")
    }

    #[test]
    fn build_export_bundle_redacts_all_sections_and_keeps_artifact_path() {
        let root = temp_root("bundle");
        let cfg = cfg_with_root(&root);
        let run_dir = root.join("runs/20261219-100000-demo");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        let artifact_value = json!({
            "rc": 0,
            "console_verdict": "clean",
            "output": "wrote /Users/alice/dev/glance/out\nAuthorization: Bearer secret-token\npassword=hunter2\napi_key=abc123\nsk-live-TOPSECRET",
            "authorization": "Bearer inline-token",
            "actor": "alice"
        });
        std::fs::write(
            run_dir.join("verdict.json"),
            serde_json::to_string_pretty(&artifact_value).expect("artifact json"),
        )
        .expect("write artifact");

        let now = 1000u64;
        acquire(
            &lease_path(&cfg),
            "agent-a",
            "lease for /Users/alice/work with Bearer lease-token",
            300,
            now,
            false,
        )
        .expect("lease");
        let profile = preset_profile("export-stage", StageKind::Twin, Preset::Lean);
        register_stage(&registry_path(&cfg), &profile, "stage-acct", 502, now).expect("register");
        create_request(
            &approvals_path(&cfg),
            "export-stage",
            ApprovalKind::HelperAction,
            "agent-a",
            "run as alice at /Users/alice/x with Bearer approval-token",
            "stage-helper --password hunter2",
            300,
            now,
        )
        .expect("approval");
        for (action, secret) in [
            ("one", "sk-old-111111"),
            ("two", "Bearer event-token"),
            ("three", "/Users/alice/secret-path"),
            ("four", "password=eventpassword"),
        ] {
            append_event(
                &events_path(&cfg),
                EventCategory::Stage,
                Some("export-stage"),
                action,
                Some("alice"),
                true,
                json!({"detail": secret}),
                now,
            )
            .expect("event");
        }

        let bundle =
            build_export_bundle(&cfg, "20261219-100000-demo", 2, now, &redactor()).expect("bundle");
        assert_eq!(bundle["schema_version"], 1);
        assert_eq!(bundle["exported_at_unix"], now);
        assert_eq!(
            bundle["artifact_path"],
            Value::String(String::from("<TMP>/runs/20261219-100000-demo/verdict.json"))
        );
        assert_eq!(bundle["artifact"]["rc"], 0);
        assert_eq!(bundle["lease"]["held"], true);
        assert_eq!(bundle["stages"].as_array().expect("stages").len(), 1);
        assert_eq!(bundle["approvals"].as_array().expect("approvals").len(), 1);
        let events = bundle["recent_events"].as_array().expect("events");
        assert_eq!(events.len(), 2, "only the newest tail is included");
        assert_eq!(events[0]["action"], "three");
        assert_eq!(events[1]["action"], "four");

        let text = serde_json::to_string(&bundle).expect("serialize");
        for forbidden in [
            "/Users/alice",
            "alice",
            "secret-token",
            "inline-token",
            "hunter2",
            "abc123",
            "TOPSECRET",
            "lease-token",
            "approval-token",
            "event-token",
            "sk-old-111111",
            "eventpassword",
        ] {
            assert!(!text.contains(forbidden), "export leaked {forbidden}");
        }
        assert!(text.contains("<HOME>"));
        assert!(text.contains("<REDACTED>"));
        assert!(text.contains("<USER>"));
    }

    #[test]
    fn write_export_bundle_is_atomic_and_missing_artifact_errors() {
        let root = temp_root("write");
        let cfg = cfg_with_root(&root);
        let run_dir = root.join("runs/20261219-100000-demo");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        std::fs::write(
            run_dir.join("verdict.json"),
            r#"{"rc":0,"console_verdict":"clean"}"#,
        )
        .expect("write");
        let bundle =
            build_export_bundle(&cfg, "20261219-100000-demo", 50, 42, &redactor()).expect("bundle");
        assert_eq!(bundle["recent_events"], json!([]));
        let out = root.join("export/out.json");
        std::fs::create_dir_all(out.parent().expect("export parent")).expect("export dir");
        write_export_bundle(&out, &bundle).expect("write export");
        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(&out).expect("read")).expect("json");
        assert_eq!(parsed, bundle);
        let entries: Vec<String> = std::fs::read_dir(out.parent().expect("parent"))
            .expect("dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["out.json"], "no temp file remains");
        assert!(build_export_bundle(&cfg, "missing-artifact", 1, 42, &redactor()).is_err());
    }

    #[test]
    fn configured_redactor_covers_stage_account_secrets_and_hostnames_in_json_export() {
        let root = temp_root("configured");
        let cfg = cfg_with_root(&root);
        let run_dir = root.join("runs/20261219-100000-demo");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        std::fs::write(
            run_dir.join("verdict.json"),
            serde_json::to_string(&json!({
                "rc": 0,
                "output": "ran as glance-stage on build-host-9 using zebra-quartz-7788"
            }))
            .expect("json"),
        )
        .expect("write");
        let configured = Redactor::for_single_user("alice", "/Users/alice")
            .expect("redactor")
            .with_accounts(Vec::new(), vec![String::from("glance-stage")])
            .with_hostnames(vec![String::from("build-host-9")])
            .with_known_secrets(&[String::from("zebra-quartz-7788")]);
        let bundle =
            build_export_bundle(&cfg, "20261219-100000-demo", 5, 42, &configured).expect("bundle");
        let text = serde_json::to_string(&bundle).expect("serialize");
        for leaked in ["glance-stage", "build-host-9", "zebra-quartz-7788"] {
            assert!(!text.contains(leaked), "export leaked {leaked}: {text}");
        }
    }

    #[test]
    fn identity_redactor_redacts_export_artifact_path_under_users_home() {
        let root = temp_root("bundle-identity-path");
        let mut cfg = cfg_with_root(&root);
        let alice_home = format!("/{}/{}", "Users", "alice");
        let evidence_root = root.join(format!("{}/{}", "Users", "alice"));
        cfg.stage.evidence = evidence_root.to_string_lossy().into_owned();
        let run_dir = evidence_root.join("runs/20261219-100000-demo");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        let artifact_value = json!({
            "rc": 0,
            "console_verdict": "clean",
            "output": format!("wrote {alice_home}/dev/glance/out\nAuthorization: Bearer secret-token\npassword=hunter2\napi_key=abc123\nsk-live-TOPSECRET"),
            "authorization": "Bearer inline-token",
            "actor": "alice"
        });
        std::fs::write(
            run_dir.join("verdict.json"),
            serde_json::to_string_pretty(&artifact_value).expect("artifact json"),
        )
        .expect("write artifact");

        let now = 1000u64;
        let lease_reason = format!("lease for {alice_home}/work with Bearer lease-token");
        acquire(&lease_path(&cfg), "agent-a", &lease_reason, 300, now, false).expect("lease");
        let profile = preset_profile("export-stage", StageKind::Twin, Preset::Lean);
        register_stage(&registry_path(&cfg), &profile, "stage-acct", 502, now).expect("register");
        let approval_reason = format!("run as alice at {alice_home}/x with Bearer approval-token");
        create_request(
            &approvals_path(&cfg),
            "export-stage",
            ApprovalKind::HelperAction,
            "agent-a",
            &approval_reason,
            "stage-helper --password hunter2",
            300,
            now,
        )
        .expect("approval");
        let secret_path = format!("{alice_home}/secret-path");
        for (action, secret) in [
            ("one", "sk-old-111111"),
            ("two", "Bearer event-token"),
            ("three", secret_path.as_str()),
            ("four", "password=eventpassword"),
        ] {
            append_event(
                &events_path(&cfg),
                EventCategory::Stage,
                Some("export-stage"),
                action,
                Some("alice"),
                true,
                json!({"detail": secret}),
                now,
            )
            .expect("event");
        }

        let bundle = build_export_bundle(&cfg, "20261219-100000-demo", 2, now, &test_redactor())
            .expect("bundle");
        assert_eq!(bundle["schema_version"], 1);
        assert_eq!(bundle["exported_at_unix"], now);
        let artifact_path = bundle["artifact_path"]
            .as_str()
            .expect("artifact_path string");
        assert!(
            !artifact_path.contains("alice") && !artifact_path.contains(&alice_home),
            "artifact_path leaked console identity: {artifact_path}"
        );
        assert!(
            artifact_path.contains("<HOME>") || artifact_path.contains("<TMP>"),
            "artifact_path must be redacted: {artifact_path}"
        );
        assert_ne!(
            artifact_path,
            run_dir.join("verdict.json").to_string_lossy()
        );
        assert_eq!(bundle["artifact"]["rc"], 0);
        assert_eq!(bundle["lease"]["held"], true);
        assert_eq!(bundle["stages"].as_array().expect("stages").len(), 1);
        assert_eq!(bundle["approvals"].as_array().expect("approvals").len(), 1);
        let events = bundle["recent_events"].as_array().expect("events");
        assert_eq!(events.len(), 2, "only the newest tail is included");
        assert_eq!(events[0]["action"], "three");
        assert_eq!(events[1]["action"], "four");

        let text = serde_json::to_string(&bundle).expect("serialize");
        for forbidden in [
            alice_home.as_str(),
            "alice",
            "secret-token",
            "inline-token",
            "hunter2",
            "abc123",
            "TOPSECRET",
            "lease-token",
            "approval-token",
            "event-token",
            "sk-old-111111",
            "eventpassword",
        ] {
            assert!(!text.contains(forbidden), "export leaked {forbidden}");
        }
        assert!(text.contains("<HOME>"));
        assert!(text.contains("<REDACTED>"));
        assert!(text.contains("<USER>"));
    }

    #[test]
    fn local_v2_export_requires_observed_identities_and_redacts_them_with_secret_file() {
        let root = temp_root("local-observed");
        let mut cfg = cfg_with_root(&root);
        cfg.mac = stage_core::config::Mac::default();
        cfg.local = stage_core::config::Local::default();
        cfg.stage.account = String::from("stageaccount");
        let console_home = format!("/{}/{}", "Users", "consoleowner");
        let stage_home = format!("/{}/{}", "Users", "stageaccount");
        let secret_file = root.join("stage-secret.txt");
        std::fs::write(&secret_file, "configured-stage-secret\n").expect("secret");
        cfg.stage.secret_file = secret_file.to_string_lossy().into_owned();
        let run_dir = root.join("runs/20261219-100000-demo");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        std::fs::write(
            run_dir.join("verdict.json"),
            json!({"output": format!("consoleowner {console_home}/x stageaccount {stage_home}/y configured-stage-secret")}).to_string(),
        )
        .expect("artifact");
        let error =
            build_export_bundle(&cfg, "20261219-100000-demo", 1, 42, &test_redactor()).unwrap_err();
        assert!(error
            .to_string()
            .contains("observed console/stage identities"));
        let identity = ObservedIdentities::new("consoleowner", "stageaccount").unwrap();
        let bundle =
            build_export_bundle_with_identity(&cfg, "20261219-100000-demo", 1, 42, &identity)
                .expect("local export");
        let text = serde_json::to_string(&bundle).unwrap();
        for forbidden in [
            String::from("consoleowner"),
            String::from("stageaccount"),
            console_home,
            stage_home,
            String::from("configured-stage-secret"),
        ] {
            assert!(!text.contains(&forbidden), "leaked {forbidden}: {text}");
        }
        assert!(text.contains("<USER>"));
        assert!(text.contains("<HOME>"));
        assert!(text.contains("<REDACTED>"));
    }

    #[test]
    fn local_v2_export_redacts_realistic_users_home_artifact_path() {
        let base = if Path::new("/dev/shm").is_dir() {
            PathBuf::from("/dev/shm")
        } else {
            std::env::temp_dir()
        };
        let root = base.join(format!(
            "stage-export-users-path-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let evidence_root = root.join("Users/consoleowner/.stage/evidence");
        std::fs::create_dir_all(&evidence_root).expect("evidence root");
        let mut cfg = cfg_with_root(&root);
        cfg.mac = stage_core::config::Mac::default();
        cfg.local = stage_core::config::Local::default();
        cfg.stage.account = String::from("stageaccount");
        cfg.stage.evidence = evidence_root.to_string_lossy().into_owned();
        cfg.stage.secret_file = String::new();
        let run_dir = evidence_root.join("runs/20261219-100000-demo");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        let users_home = format!("/{}/{}", "Users", "consoleowner");
        std::fs::write(
            run_dir.join("verdict.json"),
            json!({
                "output": format!("{users_home}/.stage/evidence/runs/x and stageaccount")
            })
            .to_string(),
        )
        .expect("artifact");
        let identity = ObservedIdentities::new("consoleowner", "stageaccount").unwrap();
        let redactor = Redactor::for_observed_identities(&identity, Vec::new()).expect("redactor");
        assert_eq!(
            redactor.scrub_str(&format!("{users_home}/.stage/evidence/runs/x/verdict.json")),
            "<HOME>/.stage/evidence/runs/x/verdict.json"
        );
        let bundle =
            build_export_bundle_with_identity(&cfg, "20261219-100000-demo", 1, 42, &identity)
                .expect("local export");
        let artifact_path = bundle["artifact_path"].as_str().expect("artifact path");
        assert!(
            !artifact_path.contains("consoleowner") && !artifact_path.contains(&users_home),
            "artifact_path leaked observed identity: {artifact_path}"
        );
        if base == Path::new("/dev/shm") {
            assert!(
                artifact_path.contains("<HOME>"),
                "artifact_path must render the observed home placeholder: {artifact_path}"
            );
        }
        let text = serde_json::to_string(&bundle).unwrap();
        assert!(!text.contains("consoleowner"), "{text}");
        assert!(!text.contains("stageaccount"), "{text}");
        assert!(!text.contains(&users_home), "{text}");
    }

    #[test]
    fn export_refuses_missing_or_empty_configured_secret_file_only_unconfigured_is_allowed() {
        let root = temp_root("secret-config");
        let mut cfg = cfg_with_root(&root);
        let run_dir = root.join("runs/20261219-100000-demo");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        std::fs::write(run_dir.join("verdict.json"), r#"{"output":"safe text"}"#)
            .expect("artifact");

        let identity =
            ObservedIdentities::new(&cfg.mac.console_user, &cfg.stage.account).expect("identity");
        let missing = root.join("missing-secret");
        cfg.stage.secret_file = missing.to_string_lossy().into_owned();
        let error =
            build_export_bundle_with_identity(&cfg, "20261219-100000-demo", 1, 42, &identity)
                .unwrap_err();
        assert!(
            matches!(error, stage_core::Error::Config(_)),
            "missing configured secret must be a canonical config error: {error:?}"
        );
        assert!(error.to_string().contains("secret"));

        let empty = root.join("empty-secret");
        std::fs::write(&empty, "\n\r\n").expect("empty secret");
        cfg.stage.secret_file = empty.to_string_lossy().into_owned();
        let error =
            build_export_bundle_with_identity(&cfg, "20261219-100000-demo", 1, 42, &identity)
                .unwrap_err();
        assert!(
            matches!(error, stage_core::Error::Config(_)),
            "empty configured secret must be a canonical config error: {error:?}"
        );
        assert!(error.to_string().contains("empty"));

        cfg.stage.secret_file = String::new();
        let bundle =
            build_export_bundle_with_identity(&cfg, "20261219-100000-demo", 1, 42, &identity)
                .expect("unconfigured secret file means no secret rule");
        assert_eq!(bundle["artifact"]["output"], "safe text");

        let valid_secret = root.join("valid-secret");
        std::fs::write(&valid_secret, "configured-value-no-newline").expect("valid secret");
        cfg.stage.secret_file = valid_secret.to_string_lossy().into_owned();
        std::fs::write(
            run_dir.join("verdict.json"),
            r#"{"output":"contains configured-value-no-newline"}"#,
        )
        .expect("artifact with secret");
        let bundle =
            build_export_bundle_with_identity(&cfg, "20261219-100000-demo", 1, 42, &identity)
                .expect("configured secret loads");
        let text = serde_json::to_string(&bundle).unwrap();
        assert!(!text.contains("configured-value-no-newline"), "{text}");
        assert!(text.contains("<REDACTED>"), "{text}");
    }

    #[test]
    fn export_expands_home_prefixed_secret_file_and_refuses_relative_path() {
        let root = temp_root("home-configured-secret");
        let personal_home = root.join("home");
        std::fs::create_dir_all(&personal_home).expect("home dir");
        let secret_file = personal_home.join("stage-account.secret");
        std::fs::write(&secret_file, "home-prefixed-secret-value\n").expect("secret");
        let mut cfg = cfg_with_root(&root);
        cfg.stage.secret_file = String::from("~/stage-account.secret");
        let run_dir = root.join("runs/20261219-100000-demo");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        std::fs::write(
            run_dir.join("verdict.json"),
            r#"{"output":"token home-prefixed-secret-value"}"#,
        )
        .expect("artifact");

        let identity =
            ObservedIdentities::new(&cfg.mac.console_user, &cfg.stage.account).expect("identity");
        let previous_home = std::env::var_os("HOME");
        std::env::set_var("HOME", &personal_home);
        let result =
            build_export_bundle_with_identity(&cfg, "20261219-100000-demo", 1, 42, &identity);
        match previous_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
        let bundle = result.expect("~/-prefixed secret file under temp HOME must load");
        let text = serde_json::to_string(&bundle).unwrap();
        assert!(!text.contains("home-prefixed-secret-value"), "{text}");
        assert!(text.contains("<REDACTED>"), "{text}");

        cfg.stage.secret_file = String::from("relative/stage.secret");
        let error =
            build_export_bundle_with_identity(&cfg, "20261219-100000-demo", 1, 42, &identity)
                .unwrap_err();
        assert!(
            matches!(error, stage_core::Error::Config(_)),
            "relative secret path must be canonical config error: {error:?}"
        );
        assert!(
            error.to_string().contains("absolute"),
            "relative path error should explain requirement: {error}"
        );
    }
}
