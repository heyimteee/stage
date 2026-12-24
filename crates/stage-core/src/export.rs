//! R23 redacted evidence and diagnostics export. Redaction uses the shared Area 01/09 redactor
//! (`stage_core::redact`) before anything leaves the host. Export bundles are written atomically.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use crate::approvals::{approvals_path, list_requests};
use crate::events::{events_path, read_events};
use crate::evidence::{list_evidence, read_evidence_verdict};
use crate::lease::{lease_path, status as lease_status, LeaseState};
use crate::redact::{ObservedIdentities, Redactor};
use crate::registry::{list_stages, registry_path};
use crate::{Config, Error, Result};

fn resolve_artifact_path(cfg: &Config, id_or_path: &str) -> Result<PathBuf> {
    let path = Path::new(id_or_path);
    if path.is_file() {
        return Ok(path.to_path_buf());
    }
    if path.is_dir() {
        let verdict = path.join("verdict.json");
        if verdict.is_file() {
            return Ok(verdict);
        }
        return Err(Error::Config(format!(
            "evidence directory {} has no verdict.json",
            path.display()
        )));
    }
    let root = cfg.evidence_root();
    let root_relative = root.join(id_or_path);
    if root_relative.is_file() {
        return Ok(root_relative);
    }
    if root_relative.is_dir() {
        let verdict = root_relative.join("verdict.json");
        if verdict.is_file() {
            return Ok(verdict);
        }
    }
    if let Some(summary) = list_evidence(cfg, None, None)?
        .into_iter()
        .find(|summary| summary.id == id_or_path)
    {
        return Ok(summary.path);
    }
    Err(Error::Config(format!("evidence not found: {id_or_path}")))
}

/// Assemble a redacted R23 export bundle for one evidence artifact plus the current lease,
/// stage registry, approvals queue and a tail of the event stream. Local-v2 callers must use
/// [`build_export_bundle_with_identity`] with observed console/stage identities; this entry point
/// refuses local-v2 configs rather than redacting with an empty console name.
pub fn build_export_bundle(
    cfg: &Config,
    id_or_path: &str,
    include_events: usize,
    now_unix: u64,
) -> Result<Value> {
    let identity = match cfg.host_topology() {
        crate::config::HostTopology::RemoteControllerV0 => {
            ObservedIdentities::new(&cfg.mac.console_user, &cfg.stage.account)
                .map_err(Error::Config)?
        }
        crate::config::HostTopology::LocalV2 => {
            return Err(Error::Config(
                "local-v2 evidence export requires observed console/stage identities from the host platform"
                    .into(),
            ))
        }
    };
    build_export_bundle_with_identity(cfg, id_or_path, include_events, now_unix, &identity)
}

/// Assemble a redacted export with validated observed console/stage identities and configured
/// stage secret redaction.
pub fn build_export_bundle_with_identity(
    cfg: &Config,
    id_or_path: &str,
    include_events: usize,
    now_unix: u64,
    identity: &ObservedIdentities,
) -> Result<Value> {
    let artifact_path = resolve_artifact_path(cfg, id_or_path)?;
    let artifact = read_evidence_verdict(cfg, id_or_path)?;
    let mut known_secrets = Vec::new();
    let configured_secret = cfg.stage.secret_file.trim();
    if !configured_secret.is_empty() {
        let secret_path = crate::config::expand_path(configured_secret);
        if !secret_path.is_absolute() {
            return Err(Error::Config(format!(
                "stage.secret_file must be an absolute or ~/-prefixed path, got {configured_secret:?}"
            )));
        }
        let text = std::fs::read_to_string(&secret_path).map_err(|error| {
            Error::Config(format!(
                "configured stage secret file could not be read: {error}"
            ))
        })?;
        let trimmed = text.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            return Err(Error::Config(String::from(
                "configured stage secret file is empty",
            )));
        }
        known_secrets.push(trimmed.to_owned());
    }
    let redactor =
        Redactor::for_observed_identities(identity, Vec::new()).with_known_secrets(&known_secrets);

    let lease_value = match lease_status(&lease_path(cfg), now_unix)? {
        None => json!({"held": false, "state": null, "lease": null}),
        Some((lease, state)) => json!({
            "held": state == LeaseState::Active,
            "state": state,
            "lease": lease,
        }),
    };
    let stages = serde_json::to_value(list_stages(&registry_path(cfg), true)?)
        .map_err(|error| Error::Config(format!("stages json: {error}")))?;
    let approvals =
        serde_json::to_value(list_requests(&approvals_path(cfg), None, None, now_unix)?)
            .map_err(|error| Error::Config(format!("approvals json: {error}")))?;
    let mut events = read_events(&events_path(cfg), None, None, None, None)?;
    if events.len() > include_events {
        events = events.split_off(events.len() - include_events);
    }
    let recent_events = serde_json::to_value(events)
        .map_err(|error| Error::Config(format!("events json: {error}")))?;

    let bundle = json!({
        "schema_version": 1,
        "exported_at_unix": now_unix,
        "artifact_path": artifact_path,
        "artifact": artifact,
        "lease": lease_value,
        "stages": stages,
        "approvals": approvals,
        "recent_events": recent_events,
    });
    // Redact the complete exported value so every string field (including artifact_path) goes
    // through the observed-identity, home-path and secret redactor.
    Ok(redactor.scrub_value(&bundle))
}

/// Atomically write an export bundle as pretty JSON (temp file + rename).
pub fn write_export_bundle(path: &Path, bundle: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("export.json")),
        std::process::id(),
        nanos
    ));
    let text = serde_json::to_string_pretty(bundle)
        .map_err(|error| Error::Config(format!("export json: {error}")))?;
    std::fs::write(&tmp, text)?;
    if let Err(error) = std::fs::rename(&tmp, path) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "returns the rename error; failing to clean up the temp file is secondary and cannot displace it"
        )]
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::Io(error));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::{create_request, ApprovalKind};
    use crate::events::{append_event, EventCategory};
    use crate::lease::acquire;
    use crate::profile::{preset_profile, Preset, StageKind};
    use crate::redact::redact_value;
    use crate::registry::register_stage;
    use serde_json::json;

    fn cfg_with_root(root: &Path) -> Config {
        Config {
            mac: crate::config::Mac {
                ssh_host: Some(String::from("macbook")),
                vnc_host: String::from("127.0.0.1"),
                vnc_port: 5900,
                console_user: String::from("alice"),
                lab_dir: String::from("dev/stage-lab"),
            },
            local: crate::config::Local::default(),
            stage: crate::config::Stage {
                name: String::from("glance"),
                account: String::from("glance-stage"),
                uid: 502,
                secret_file: String::new(),
                shared: String::from("/Users/Shared/glance-lab"),
                evidence: root.to_string_lossy().into_owned(),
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
            shadow: crate::config::ShadowConfig::default(),
        }
    }

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "stage-export-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        root
    }

    #[test]
    fn redact_value_scrubs_home_user_tokens_and_secret_lines() {
        let input = json!({
            "path": "/Users/alice/dev/glance/file.txt",
            "nested": [
                "/Users/alice/Library/Logs/x",
                {"note": "contact alice at /Users/alice/x"},
                {"console_user": "alice"}
            ],
            "password": "hunter2",
            "client_secret": "s3cr3t",
            "api_key": "plain-api-key",
            "authorization": "Bearer token-value",
            "null_secret": null,
            "log": "Authorization: Bearer tok_ABC123\nAuthorization: Bearer abc.def\npassword=hunter2\nclient_secret: s3cr3t\nACCESS_TOKEN=abc123\napi_key=xyz987\nsecret: mysecret\nsk-proj-ABCDEF123456\nsk-ant-123456",
            "plain": "Bearer standalone-token and sk-live-999999",
            "safe": "ok text"
        });
        let redacted = redact_value(&input, "alice", "/Users/alice");
        let text = serde_json::to_string(&redacted).expect("serialize");
        for forbidden in [
            "/Users/alice",
            "alice",
            "hunter2",
            "s3cr3t",
            "plain-api-key",
            "token-value",
            "tok_ABC123",
            "abc.def",
            "abc123",
            "xyz987",
            "mysecret",
            "sk-proj-ABCDEF123456",
            "sk-ant-123456",
            "standalone-token",
            "sk-live-999999",
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden}: {text}");
        }
        assert_eq!(redacted["password"], "<REDACTED>");
        assert_eq!(redacted["client_secret"], "<REDACTED>");
        assert_eq!(redacted["api_key"], "<REDACTED>");
        assert_eq!(redacted["authorization"], "<REDACTED>");
        assert_eq!(redacted["null_secret"], Value::Null);
        assert_eq!(redacted["safe"], "ok text");
        assert_eq!(redacted["path"], "<HOME>/dev/glance/file.txt");
        assert_eq!(redacted["nested"][0], "<HOME>/Library/Logs/x");
        assert_eq!(redacted["nested"][1]["note"], "contact <USER> at <HOME>/x");
        assert_eq!(redacted["nested"][2]["console_user"], "<USER>");
        let log = redacted["log"].as_str().expect("log string");
        assert!(log.contains("Authorization: Bearer <REDACTED>"), "{log}");
        assert!(log.contains("password=<REDACTED>"), "{log}");
        assert!(log.contains("secret: <REDACTED>"), "{log}");
        assert!(log.contains("api_key=<REDACTED>"), "{log}");
        assert!(!log.contains("sk-"), "{log}");
    }

    #[test]
    fn build_export_bundle_redacts_all_sections_including_artifact_path() {
        let root = temp_root("bundle");
        let mut cfg = cfg_with_root(&root);
        let evidence_root = root.join("Users/alice");
        cfg.stage.evidence = evidence_root.to_string_lossy().into_owned();
        let run_dir = evidence_root.join("runs/20261219-100000-demo");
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

        let bundle = build_export_bundle(&cfg, "20261219-100000-demo", 2, now).expect("bundle");
        assert_eq!(bundle["schema_version"], 1);
        assert_eq!(bundle["exported_at_unix"], now);
        let artifact_path = bundle["artifact_path"]
            .as_str()
            .expect("artifact_path string");
        let alice_home = format!("/{}/{}", "Users", "alice");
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
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn local_v2_export_requires_observed_identities_and_redacts_them_with_secret_file() {
        let root = temp_root("local-observed");
        let mut cfg = cfg_with_root(&root);
        cfg.mac = crate::config::Mac::default();
        cfg.local = crate::config::Local::default();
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
            serde_json::json!({"output": format!("consoleowner {console_home}/x stageaccount {stage_home}/y configured-stage-secret")}).to_string(),
        )
        .expect("artifact");
        let error = build_export_bundle(&cfg, "20261219-100000-demo", 1, 42).unwrap_err();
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
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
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
        cfg.mac = crate::config::Mac::default();
        cfg.local = crate::config::Local::default();
        cfg.stage.account = String::from("stageaccount");
        cfg.stage.evidence = evidence_root.to_string_lossy().into_owned();
        cfg.stage.secret_file = String::new();
        let run_dir = evidence_root.join("runs/20261219-100000-demo");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        let users_home = format!("/{}/{}", "Users", "consoleowner");
        std::fs::write(
            run_dir.join("verdict.json"),
            serde_json::json!({
                "output": format!("{users_home}/.stage/evidence/runs/x and stageaccount")
            })
            .to_string(),
        )
        .expect("artifact");
        let identity = ObservedIdentities::new("consoleowner", "stageaccount").unwrap();
        let redactor = Redactor::for_observed_identities(&identity, Vec::new());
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
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn export_refuses_missing_or_empty_configured_secret_file_only_unconfigured_is_allowed() {
        let root = temp_root("secret-config");
        let mut cfg = cfg_with_root(&root);
        let run_dir = root.join("runs/20261219-100000-demo");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        std::fs::write(run_dir.join("verdict.json"), r#"{"output":"safe text"}"#)
            .expect("artifact");

        let missing = root.join("missing-secret");
        cfg.stage.secret_file = missing.to_string_lossy().into_owned();
        let error = build_export_bundle(&cfg, "20261219-100000-demo", 1, 42).unwrap_err();
        assert!(
            matches!(error, Error::Config(_)),
            "missing configured secret must be a canonical config error: {error:?}"
        );
        assert!(error.to_string().contains("secret"));

        let empty = root.join("empty-secret");
        std::fs::write(&empty, "\n\r\n").expect("empty secret");
        cfg.stage.secret_file = empty.to_string_lossy().into_owned();
        let error = build_export_bundle(&cfg, "20261219-100000-demo", 1, 42).unwrap_err();
        assert!(
            matches!(error, Error::Config(_)),
            "empty configured secret must be a canonical config error: {error:?}"
        );
        assert!(error.to_string().contains("empty"));

        cfg.stage.secret_file = String::new();
        let bundle = build_export_bundle(&cfg, "20261219-100000-demo", 1, 42)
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
        let bundle = build_export_bundle(&cfg, "20261219-100000-demo", 1, 42)
            .expect("configured secret loads");
        let text = serde_json::to_string(&bundle).unwrap();
        assert!(!text.contains("configured-value-no-newline"), "{text}");
        assert!(text.contains("<REDACTED>"), "{text}");

        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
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

        let previous_home = std::env::var_os("HOME");
        std::env::set_var("HOME", &personal_home);
        let result = build_export_bundle(&cfg, "20261219-100000-demo", 1, 42);
        match previous_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
        let bundle = result.expect("~/-prefixed secret file under temp HOME must load");
        let text = serde_json::to_string(&bundle).unwrap();
        assert!(!text.contains("home-prefixed-secret-value"), "{text}");
        assert!(text.contains("<REDACTED>"), "{text}");

        cfg.stage.secret_file = String::from("relative/stage.secret");
        let error = build_export_bundle(&cfg, "20261219-100000-demo", 1, 42).unwrap_err();
        assert!(
            matches!(error, Error::Config(_)),
            "relative secret path must be canonical config error: {error:?}"
        );
        assert!(
            error.to_string().contains("absolute"),
            "relative path error should explain requirement: {error}"
        );
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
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
        let bundle = build_export_bundle(&cfg, "20261219-100000-demo", 50, 42).expect("bundle");
        assert_eq!(bundle["recent_events"], json!([]));
        let out = root.join("export/out.json");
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
        assert!(build_export_bundle(&cfg, "missing-artifact", 1, 42).is_err());
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(&root);
    }
}
