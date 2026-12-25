#[cfg(test)]
mod tests {
    use serde_json::Value;
    use stage_core::approvals::approvals_path;
    use stage_core::events::events_path;
    use stage_core::export::{build_export_bundle, write_export_bundle};
    use stage_core::lease::lease_path;
    use stage_core::redact::Redactor;
    use stage_core::registry::registry_path;
    use stage_core::Config;
    use std::path::Path;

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
                ssh_host: String::from("macbook"),
                vnc_host: String::from("127.0.0.1"),
                vnc_port: 5900,
                console_user: String::from("alice"),
                lab_dir: String::from("dev/stage-lab"),
            },
            stage: stage_core::config::Stage {
                name: String::from("glance"),
                account: String::from("glance-stage"),
                uid: 502,
                secret_file: String::from("~/.secret"),
                shared: String::from("/Users/Shared/glance-lab"),
                evidence: root.to_string_lossy().into_owned(),
                idle_down_minutes: None,
            },
            shadow: stage_core::config::ShadowConfig::default(),
        }
    }

    fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
        stage_test_support::short_temp_root().expect("short temp root")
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
            Value::String(run_dir.join("verdict.json").to_string_lossy().into_owned())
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
}
