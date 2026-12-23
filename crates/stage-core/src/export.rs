//! R23 redacted evidence and diagnostics export. Redaction scrubs home paths, console-user
//! mentions, Bearer tokens, `sk-`/API-key-like secrets and password/secret key-value lines before
//! anything leaves the host. Export bundles are written atomically.

use regex::Regex;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::approvals::{approvals_path, list_requests};
use crate::events::{events_path, read_events};
use crate::evidence::{list_evidence, read_evidence_verdict};
use crate::lease::{lease_path, status as lease_status, LeaseState};
use crate::registry::{list_stages, registry_path};
use crate::{Config, Error, Result};

fn bearer_header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    static_regex(
        &RE,
        r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]+",
    )
}

fn bearer_any_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    static_regex(&RE, r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")
}

fn sk_secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    static_regex(&RE, r"(?i)\bsk[-_][A-Za-z0-9._-]{3,}")
}

fn secret_kv_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?i)\b([A-Za-z0-9_-]*(?:password|passwd|secret|token)[A-Za-z0-9_-]*)("?)(\s*[:=]\s*|\s+)("[^"]*"|'[^']*'|[^\s,;}\]]+)"#,
    )
}

fn api_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    static_regex(
        &RE,
        r#"(?i)\b(x[-_]?api[-_]?key|api[ _-]?key|apikey)\b("?)(\s*[:=]\s*|\s+)("[^"]*"|'[^']*'|[^\s,;}\]]+)"#,
    )
}

#[allow(clippy::expect_used)]
fn static_regex(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("static redaction regex"))
}

fn sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "authorization",
        "credential",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

struct Redactor {
    home_paths: Vec<String>,
    console_user_re: Option<Regex>,
}

impl Redactor {
    fn new(console_user: &str, home_dir: &str) -> Self {
        let console_user = console_user.trim();
        let mut home_paths = Vec::new();
        let trimmed_home = home_dir.trim().trim_end_matches('/');
        if !trimmed_home.is_empty() {
            home_paths.push(trimmed_home.to_owned());
        }
        if !console_user.is_empty() {
            let console_path = format!("/Users/{console_user}");
            if !home_paths.iter().any(|path| path == &console_path) {
                home_paths.push(console_path);
            }
        }
        // Replace longer prefixes first so a more specific home wins.
        home_paths.sort_by_key(|path| std::cmp::Reverse(path.len()));
        let console_user_re = if console_user.is_empty() {
            None
        } else {
            Regex::new(&format!(r"(?i)\b{}\b", regex::escape(console_user))).ok()
        };
        Redactor {
            home_paths,
            console_user_re,
        }
    }

    fn scrub_string(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for home in &self.home_paths {
            if !home.is_empty() && out.contains(home) {
                out = out.replace(home, "<HOME>");
            }
        }
        if let Some(re) = &self.console_user_re {
            out = re.replace_all(&out, "<USER>").into_owned();
        }
        out = bearer_header_re()
            .replace_all(&out, "${1}<REDACTED>")
            .into_owned();
        out = bearer_any_re()
            .replace_all(&out, "Bearer <REDACTED>")
            .into_owned();
        out = sk_secret_re().replace_all(&out, "<REDACTED>").into_owned();
        out = secret_kv_re()
            .replace_all(&out, "${1}${2}${3}<REDACTED>")
            .into_owned();
        out = api_key_re()
            .replace_all(&out, "${1}${2}${3}<REDACTED>")
            .into_owned();
        out
    }

    fn scrub(&self, value: &Value) -> Value {
        match value {
            Value::String(text) => Value::String(self.scrub_string(text)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.scrub(item)).collect())
            }
            Value::Object(object) => {
                let mut out = Map::new();
                for (key, item) in object {
                    if sensitive_key(key) && !item.is_null() {
                        out.insert(key.clone(), Value::String(String::from("<REDACTED>")));
                    } else {
                        out.insert(key.clone(), self.scrub(item));
                    }
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
}

/// Recursively redact a JSON value. Home paths become `<HOME>`, standalone console-user mentions
/// become `<USER>`, and secrets become `<REDACTED>`.
pub fn redact_value(value: &Value, console_user: &str, home_dir: &str) -> Value {
    Redactor::new(console_user, home_dir).scrub(value)
}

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
/// stage registry, approvals queue and a tail of the event stream.
pub fn build_export_bundle(
    cfg: &Config,
    id_or_path: &str,
    include_events: usize,
    now_unix: u64,
) -> Result<Value> {
    let artifact_path = resolve_artifact_path(cfg, id_or_path)?;
    let artifact = read_evidence_verdict(cfg, id_or_path)?;
    let console_user = cfg.mac.console_user.as_str();
    let home_dir = format!("/Users/{}", cfg.mac.console_user);
    let redact = |value: &Value| redact_value(value, console_user, &home_dir);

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

    Ok(json!({
        "schema_version": 1,
        "exported_at_unix": now_unix,
        "artifact_path": artifact_path,
        "artifact": redact(&artifact),
        "lease": redact(&lease_value),
        "stages": redact(&stages),
        "approvals": redact(&approvals),
        "recent_events": redact(&recent_events),
    }))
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
    use crate::registry::register_stage;
    use serde_json::json;

    fn cfg_with_root(root: &Path) -> Config {
        Config {
            mac: crate::config::Mac {
                ssh_host: String::from("macbook"),
                vnc_host: String::from("127.0.0.1"),
                vnc_port: 5900,
                console_user: String::from("alice"),
                lab_dir: String::from("dev/stage-lab"),
            },
            stage: crate::config::Stage {
                name: String::from("glance"),
                account: String::from("glance-stage"),
                uid: 502,
                secret_file: String::from("~/.secret"),
                shared: String::from("/Users/Shared/glance-lab"),
                evidence: root.to_string_lossy().into_owned(),
                idle_down_minutes: None,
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

        let bundle = build_export_bundle(&cfg, "20261219-100000-demo", 2, now).expect("bundle");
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
