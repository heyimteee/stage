//! Durable append-only JSONL control-plane event stream at `<evidence_root>/events.jsonl`.
//! Sequence numbers are monotonic starting at 1. Reads return a chronological slice (ascending
//! `seq`) after an optional cursor, with optional category/stage filters and a limit on the
//! number of returned events.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::{Config, Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Lease,
    Stage,
    Approval,
    Shadow,
    Evidence,
    Helper,
}

impl EventCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            EventCategory::Lease => "lease",
            EventCategory::Stage => "stage",
            EventCategory::Approval => "approval",
            EventCategory::Shadow => "shadow",
            EventCategory::Evidence => "evidence",
            EventCategory::Helper => "helper",
        }
    }
}

impl fmt::Display for EventCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EventCategory {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "lease" => Ok(EventCategory::Lease),
            "stage" => Ok(EventCategory::Stage),
            "approval" => Ok(EventCategory::Approval),
            "shadow" => Ok(EventCategory::Shadow),
            "evidence" => Ok(EventCategory::Evidence),
            "helper" => Ok(EventCategory::Helper),
            other => Err(format!(
                "unknown event category '{other}' (expected lease, stage, approval, shadow, evidence or helper)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StageEvent {
    pub seq: u64,
    pub ts_unix: u64,
    pub category: EventCategory,
    #[serde(default)]
    pub stage: Option<String>,
    pub action: String,
    #[serde(default)]
    pub actor: Option<String>,
    pub ok: bool,
    #[serde(default)]
    pub detail: Value,
}

/// The append-only event stream lives beside evidence under the evidence root.
pub fn events_path(cfg: &Config) -> PathBuf {
    cfg.evidence_root().join("events.jsonl")
}

fn last_seq(path: &Path) -> Result<u64> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(Error::Io(error)),
    };
    let mut last = 0u64;
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let event: StageEvent = serde_json::from_str(trimmed).map_err(|error| {
            Error::Config(format!(
                "events {} line {}: {error}",
                path.display(),
                index + 1
            ))
        })?;
        if event.seq > last {
            last = event.seq;
        }
    }
    Ok(last)
}

/// Append one event with `seq = last_seq + 1` as a single JSON line, creating parent directories
/// when needed. Missing files start at seq 1.
#[allow(clippy::too_many_arguments)]
pub fn append_event(
    path: &Path,
    category: EventCategory,
    stage: Option<&str>,
    action: &str,
    actor: Option<&str>,
    ok: bool,
    detail: Value,
    now_unix: u64,
) -> Result<StageEvent> {
    let next = last_seq(path)?
        .checked_add(1)
        .ok_or_else(|| Error::Config(String::from("event sequence overflow")))?;
    let event = StageEvent {
        seq: next,
        ts_unix: now_unix,
        category,
        stage: stage.map(str::to_owned),
        action: action.to_owned(),
        actor: actor.map(str::to_owned),
        ok,
        detail,
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let line = serde_json::to_string(&event)
        .map_err(|error| Error::Config(format!("event json: {error}")))?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(event)
}

/// Read events in chronological (`seq`) order. Missing files return an empty Vec. `since_seq`
/// keeps only events with `seq > since`; `limit` truncates to the first N matching events in that
/// chronological slice.
pub fn read_events(
    path: &Path,
    since_seq: Option<u64>,
    category_filter: Option<EventCategory>,
    stage_filter: Option<&str>,
    limit: Option<usize>,
) -> Result<Vec<StageEvent>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(Error::Io(error)),
    };
    if limit == Some(0) {
        return Ok(Vec::new());
    }
    let since = since_seq.unwrap_or(0);
    let stage_filter = stage_filter.map(str::trim);
    let mut events = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let event: StageEvent = serde_json::from_str(trimmed).map_err(|error| {
            Error::Config(format!(
                "events {} line {}: {error}",
                path.display(),
                index + 1
            ))
        })?;
        if event.seq <= since {
            continue;
        }
        if let Some(category) = category_filter {
            if event.category != category {
                continue;
            }
        }
        if let Some(stage) = stage_filter {
            if event.stage.as_deref() != Some(stage) {
                continue;
            }
        }
        events.push(event);
        if let Some(limit) = limit {
            if events.len() >= limit {
                break;
            }
        }
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_path(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "stage-events-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        root.join("events.jsonl")
    }

    fn cleanup(path: &Path) {
        if let Some(parent) = path.parent() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test cleanup of the temporary directory is best-effort and has no error channel"
            )]
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn events_path_is_under_evidence_root() {
        let root = std::env::temp_dir().join(format!("stage-events-cfg-{}", std::process::id()));
        let cfg = Config {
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
                secret_file: String::from("~/.secret"),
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
        };
        assert_eq!(events_path(&cfg), root.join("events.jsonl"));
    }

    #[test]
    fn append_computes_monotonic_seq_creates_parents_and_appends_jsonl() {
        let path = temp_path("append");
        assert!(read_events(&path, None, None, None, None)
            .expect("missing")
            .is_empty());

        let first = append_event(
            &path,
            EventCategory::Lease,
            None,
            "acquire",
            Some("stage-gates"),
            true,
            json!({"owner": "stage-gates"}),
            100,
        )
        .expect("first");
        assert_eq!(first.seq, 1);
        assert_eq!(first.ts_unix, 100);
        assert_eq!(first.category, EventCategory::Lease);
        assert_eq!(first.stage, None);
        assert_eq!(first.action, "acquire");
        assert_eq!(first.actor.as_deref(), Some("stage-gates"));
        assert!(first.ok);
        assert_eq!(first.detail, json!({"owner": "stage-gates"}));

        let second = append_event(
            &path,
            EventCategory::Stage,
            Some("glance"),
            "create",
            None,
            false,
            json!({"uid": 502}),
            101,
        )
        .expect("second");
        assert_eq!(second.seq, 2);
        assert_eq!(second.stage.as_deref(), Some("glance"));
        assert!(!second.ok);

        let third = append_event(
            &path,
            EventCategory::Approval,
            Some("glance"),
            "request",
            Some("agent-a"),
            true,
            Value::Null,
            102,
        )
        .expect("third");
        assert_eq!(third.seq, 3);

        let text = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        for line in &lines {
            let parsed: StageEvent = serde_json::from_str(line).expect("line json");
            assert!(parsed.seq >= 1);
        }
        cleanup(&path);
    }

    #[test]
    fn read_events_is_chronological_with_filters_and_limit_slice() {
        let path = temp_path("read");
        append_event(
            &path,
            EventCategory::Lease,
            None,
            "acquire",
            Some("actor-1"),
            true,
            json!({"n": 1}),
            10,
        )
        .expect("e1");
        append_event(
            &path,
            EventCategory::Stage,
            Some("alpha"),
            "create",
            None,
            true,
            json!({"n": 2}),
            11,
        )
        .expect("e2");
        append_event(
            &path,
            EventCategory::Approval,
            Some("alpha"),
            "request",
            Some("agent-a"),
            true,
            json!({"n": 3}),
            12,
        )
        .expect("e3");
        append_event(
            &path,
            EventCategory::Stage,
            Some("beta"),
            "transition",
            None,
            true,
            json!({"n": 4}),
            13,
        )
        .expect("e4");

        let all = read_events(&path, None, None, None, None).expect("all");
        let seqs: Vec<u64> = all.iter().map(|event| event.seq).collect();
        assert_eq!(seqs, vec![1, 2, 3, 4]);

        let after = read_events(&path, Some(2), None, None, None).expect("after");
        let seqs: Vec<u64> = after.iter().map(|event| event.seq).collect();
        assert_eq!(seqs, vec![3, 4]);
        assert!(read_events(&path, Some(4), None, None, None)
            .expect("after end")
            .is_empty());

        let stages =
            read_events(&path, None, Some(EventCategory::Stage), None, None).expect("category");
        let seqs: Vec<u64> = stages.iter().map(|event| event.seq).collect();
        assert_eq!(seqs, vec![2, 4]);

        let alpha = read_events(&path, None, None, Some("alpha"), None).expect("stage");
        let seqs: Vec<u64> = alpha.iter().map(|event| event.seq).collect();
        assert_eq!(seqs, vec![2, 3]);

        let combined = read_events(
            &path,
            Some(1),
            Some(EventCategory::Approval),
            Some("alpha"),
            Some(1),
        )
        .expect("combined");
        let seqs: Vec<u64> = combined.iter().map(|event| event.seq).collect();
        assert_eq!(seqs, vec![3]);

        let limited = read_events(&path, None, None, None, Some(2)).expect("limit");
        let seqs: Vec<u64> = limited.iter().map(|event| event.seq).collect();
        assert_eq!(seqs, vec![1, 2], "limit is a chronological slice");
        assert!(read_events(&path, None, None, None, Some(0))
            .expect("zero limit")
            .is_empty());
        cleanup(&path);
    }

    #[test]
    fn malformed_event_line_is_a_config_error() {
        let path = temp_path("malformed");
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, "not json\n").expect("write");
        let error = read_events(&path, None, None, None, None).expect_err("malformed");
        assert!(matches!(error, Error::Config(_)), "{error:?}");
        let error = append_event(
            &path,
            EventCategory::Helper,
            None,
            "op",
            None,
            true,
            Value::Null,
            1,
        )
        .expect_err("malformed append");
        assert!(matches!(error, Error::Config(_)), "{error:?}");
        cleanup(&path);
    }
}
