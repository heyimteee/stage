//! Twin + Shadow composite certification (R8/R11): a release is certified only when both the
//! Stage Host regression evidence (Twin) and the real-panel hidden evidence (Shadow) are clean,
//! for the same app commit and binary, within the policy age window.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

use crate::shadow::{valid_consent, ShadowVerdict, SHADOW_BADGE, SHADOW_KIND};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineStateChange {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub before: String,
    #[serde(default)]
    pub after: String,
    /// A change the run already attributed to the console user (for example their own volume
    /// keys) is explained; every unexplained change blocks certification.
    #[serde(default)]
    pub explained: bool,
}

/// Evidence read from a Stage Host (Twin/account stage) away run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwinEvidence {
    pub run_id: String,
    pub app_commit: String,
    pub app_binary_sha256: String,
    pub rc: i32,
    pub console_verdict: String,
    #[serde(default)]
    pub stage_notifications_onscreen: bool,
    #[serde(default)]
    pub stage_prompts_during: u64,
    #[serde(default)]
    pub machine_state_changes: Vec<MachineStateChange>,
    pub finished_at_unix_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposePolicy {
    pub max_age_secs: u64,
}

impl Default for ComposePolicy {
    fn default() -> Self {
        Self {
            max_age_secs: 24 * 60 * 60,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompositeOverall {
    Certified,
    Incomplete,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeVerdict {
    pub overall: CompositeOverall,
    pub app_commit: String,
    pub app_binary_sha256: String,
    pub twin_run_id: String,
    pub shadow_run_id: String,
    pub twin_proved: Vec<String>,
    pub shadow_proved: Vec<String>,
    pub not_proved: Vec<String>,
    pub problems: Vec<String>,
}

fn is_clean(verdict: &str) -> bool {
    verdict.trim().eq_ignore_ascii_case("clean")
}

fn twin_checks(twin: &TwinEvidence) -> Vec<String> {
    let mut problems = Vec::new();
    if twin.rc != 0 {
        problems.push(format!("twin rc is {}, expected 0", twin.rc));
    }
    if !is_clean(&twin.console_verdict) {
        problems.push(format!(
            "twin console_verdict is {:?}, expected clean",
            twin.console_verdict
        ));
    }
    if twin.stage_notifications_onscreen {
        problems.push(String::from("twin had stage notifications onscreen"));
    }
    if twin.stage_prompts_during > 0 {
        problems.push(format!(
            "twin had {} stage prompt(s) during the run",
            twin.stage_prompts_during
        ));
    }
    let unexplained: Vec<&MachineStateChange> = twin
        .machine_state_changes
        .iter()
        .filter(|change| !change.explained)
        .collect();
    if !unexplained.is_empty() {
        problems.push(format!(
            "twin had {} unexplained machine_state_changes: {}",
            unexplained.len(),
            unexplained
                .iter()
                .map(|change| change.key.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    problems
}

fn shadow_checks(shadow: &ShadowVerdict) -> Vec<String> {
    let mut problems = Vec::new();
    if shadow.kind != SHADOW_KIND {
        problems.push(format!(
            "shadow kind is {:?}, expected {SHADOW_KIND:?}",
            shadow.kind
        ));
    }
    if shadow.badge != SHADOW_BADGE {
        problems.push(format!(
            "shadow badge is {:?}, expected {SHADOW_BADGE:?}",
            shadow.badge
        ));
    }
    if !valid_consent(&shadow.consent) {
        problems.push(String::from(
            "shadow consent is missing or shorter than 4 non-whitespace characters",
        ));
    }
    if shadow.rc != 0 {
        problems.push(format!("shadow rc is {}, expected 0", shadow.rc));
    }
    if !is_clean(&shadow.console_verdict) {
        problems.push(format!(
            "shadow console_verdict is {:?}, expected clean",
            shadow.console_verdict
        ));
    }
    if shadow.watcher_violations > 0 {
        problems.push(format!(
            "shadow had {} hidden-watcher violation(s)",
            shadow.watcher_violations
        ));
    }
    if shadow.frontmost_hijacked {
        problems.push(String::from("shadow frontmost_hijacked is true"));
    }
    if shadow.physical_panel_checks.is_empty() {
        problems.push(String::from("shadow has no physical_panel_checks"));
    } else {
        for check in &shadow.physical_panel_checks {
            if !check.passed {
                if check.detail.trim().is_empty() {
                    problems.push(format!(
                        "shadow physical_panel_checks failed: {}",
                        check.name
                    ));
                } else {
                    problems.push(format!(
                        "shadow physical_panel_checks failed: {} ({})",
                        check.name, check.detail
                    ));
                }
            }
        }
    }
    problems
}

fn cross_checks(
    twin: &TwinEvidence,
    shadow: &ShadowVerdict,
    policy: &ComposePolicy,
) -> Vec<String> {
    let mut problems = Vec::new();
    let t_commit = twin.app_commit.trim();
    let s_commit = shadow.app_commit.trim();
    if t_commit.is_empty() && s_commit.is_empty() {
        problems.push(String::from("app_commit is empty on both halves"));
    } else {
        if t_commit.is_empty() {
            problems.push(String::from("twin app_commit is empty"));
        }
        if s_commit.is_empty() {
            problems.push(String::from("shadow app_commit is empty"));
        }
        if !t_commit.is_empty() && !s_commit.is_empty() && t_commit != s_commit {
            problems.push(format!(
                "app_commit mismatch: twin {t_commit}, shadow {s_commit}"
            ));
        }
    }

    let t_sha = twin.app_binary_sha256.trim();
    let s_sha = shadow.app_binary_sha256.trim();
    if t_sha.is_empty() && s_sha.is_empty() {
        problems.push(String::from("app_binary_sha256 is empty on both halves"));
    } else {
        if t_sha.is_empty() {
            problems.push(String::from("twin app_binary_sha256 is empty"));
        }
        if s_sha.is_empty() {
            problems.push(String::from("shadow app_binary_sha256 is empty"));
        }
        if !t_sha.is_empty() && !s_sha.is_empty() && t_sha != s_sha {
            problems.push(format!(
                "app_binary_sha256 mismatch: twin {t_sha}, shadow {s_sha}"
            ));
        }
    }

    if twin.finished_at_unix_ms == 0 || shadow.finished_at_unix_ms == 0 {
        problems.push(String::from("evidence finished_at_unix_ms is missing"));
    } else {
        let skew_ms = twin
            .finished_at_unix_ms
            .abs_diff(shadow.finished_at_unix_ms);
        let max_ms = policy.max_age_secs.saturating_mul(1_000);
        if skew_ms > max_ms {
            problems.push(format!(
                "evidence age skew {}s exceeds max {}s",
                skew_ms / 1_000,
                policy.max_age_secs
            ));
        }
    }
    problems
}

fn parse_real_twin_verdict(raw: &Value) -> Result<TwinEvidence, String> {
    let text = |key: &str| {
        raw.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .filter(|value| !value.trim().is_empty())
    };
    let run_id = text("job_id")
        .or_else(|| text("bundle"))
        .or_else(|| text("run_id"))
        .ok_or_else(|| String::from("twin verdict.json has no job_id or bundle (run_id)"))?;
    let rc = raw
        .get("rc")
        .and_then(Value::as_i64)
        .ok_or_else(|| String::from("twin verdict.json has no numeric rc"))?;
    let rc = i32::try_from(rc).map_err(|_| format!("twin verdict.json rc {rc} out of range"))?;
    let console_verdict = raw
        .get("console_verdict")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| String::from("twin verdict.json has no console_verdict"))?;
    let ended = raw
        .get("ended")
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_f64().map(|seconds| seconds.max(0.0) as u64))
        })
        .ok_or_else(|| String::from("twin verdict.json has no numeric ended"))?;
    let finished_at_unix_ms = raw
        .get("finished_at_unix_ms")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| ended.saturating_mul(1_000));
    let stage_notifications_onscreen = raw
        .get("stage_notifications_onscreen")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let stage_prompts_during = raw
        .get("stage_prompts_during")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let machine_state_changes = match raw.get("machine_state_changes") {
        Some(Value::Null) | None => Vec::new(),
        Some(value) => serde_json::from_value::<Vec<MachineStateChange>>(value.clone())
            .map_err(|error| format!("twin verdict.json machine_state_changes: {error}"))?,
    };
    Ok(TwinEvidence {
        run_id,
        app_commit: text("app_commit").unwrap_or_default(),
        app_binary_sha256: text("app_binary_sha256").unwrap_or_default(),
        rc,
        console_verdict,
        stage_notifications_onscreen,
        stage_prompts_during,
        machine_state_changes,
        finished_at_unix_ms,
    })
}

/// Load Twin evidence from either a direct `TwinEvidence` JSON file, a real Stage run bundle
/// directory (containing `verdict.json`), or that `verdict.json` itself. A real Stage verdict has
/// `job_id`/`bundle`, `ended` (seconds), `rc`, `console_verdict`, `stage_notifications_onscreen`,
/// `stage_prompts_during` and `machine_state_changes`; app commit/sha256 overrides fill fields the
/// raw verdict does not carry, without overwriting values already present.
pub fn load_twin_evidence(
    path: &Path,
    app_commit_override: Option<&str>,
    app_sha256_override: Option<&str>,
) -> Result<TwinEvidence, String> {
    let file: PathBuf = if path.is_dir() {
        path.join("verdict.json")
    } else {
        path.to_path_buf()
    };
    if path.is_dir() && path.join("import.json").is_file() {
        return Err(String::from(
            "imported evidence is not certifiable by default (allow_imported=false)",
        ));
    }
    let text = std::fs::read_to_string(&file)
        .map_err(|error| format!("read twin evidence {}: {error}", file.display()))?;
    let raw: Value = serde_json::from_str(&text)
        .map_err(|error| format!("parse twin evidence {}: {error}", file.display()))?;
    if raw.get("trust").and_then(Value::as_str) == Some("imported") {
        return Err(String::from(
            "imported evidence is not certifiable by default (allow_imported=false)",
        ));
    }
    let mut evidence = if raw.get("run_id").is_some() {
        serde_json::from_value::<TwinEvidence>(raw)
            .map_err(|error| format!("parse TwinEvidence {}: {error}", file.display()))?
    } else {
        parse_real_twin_verdict(&raw)?
    };
    if evidence.app_commit.trim().is_empty() {
        if let Some(commit) = app_commit_override {
            evidence.app_commit = commit.trim().to_owned();
        }
    }
    if evidence.app_binary_sha256.trim().is_empty() {
        if let Some(sha) = app_sha256_override {
            evidence.app_binary_sha256 = sha.trim().to_owned();
        }
    }
    Ok(evidence)
}

/// Compose Twin and Shadow evidence into a certification verdict. Missing halves are always
/// `Incomplete`, never `Certified`; any check failure on both present halves is `Failed`; all
/// checks clean is `Certified` with explicit attribution.
pub fn compose(
    twin: Option<&TwinEvidence>,
    shadow: Option<&ShadowVerdict>,
    policy: &ComposePolicy,
) -> CompositeVerdict {
    let twin_run_id = twin.map(|t| t.run_id.clone()).unwrap_or_default();
    let shadow_run_id = shadow.map(|s| s.run_id.clone()).unwrap_or_default();
    let app_commit = twin
        .map(|t| t.app_commit.clone())
        .filter(|value| !value.trim().is_empty())
        .or_else(|| shadow.map(|s| s.app_commit.clone()))
        .unwrap_or_default();
    let app_binary_sha256 = twin
        .map(|t| t.app_binary_sha256.clone())
        .filter(|value| !value.trim().is_empty())
        .or_else(|| shadow.map(|s| s.app_binary_sha256.clone()))
        .unwrap_or_default();

    let (twin, shadow) = match (twin, shadow) {
        (Some(twin), Some(shadow)) => (twin, shadow),
        (twin, shadow) => {
            let mut problems = Vec::new();
            let mut not_proved = Vec::new();
            if twin.is_none() {
                problems.push(String::from("twin evidence is missing"));
                not_proved.push(String::from("twin evidence"));
            }
            if shadow.is_none() {
                problems.push(String::from("shadow evidence is missing"));
                not_proved.push(String::from("shadow evidence"));
            }
            return CompositeVerdict {
                overall: CompositeOverall::Incomplete,
                app_commit,
                app_binary_sha256,
                twin_run_id,
                shadow_run_id,
                twin_proved: Vec::new(),
                shadow_proved: Vec::new(),
                not_proved,
                problems,
            };
        }
    };
    let twin_issues = twin_checks(twin);
    let shadow_issues = shadow_checks(shadow);
    let cross_issues = cross_checks(twin, shadow, policy);
    let mut problems = Vec::new();
    problems.extend(twin_issues.iter().cloned());
    problems.extend(shadow_issues.iter().cloned());
    problems.extend(cross_issues.iter().cloned());

    let twin_ok = twin_issues.is_empty();
    let shadow_ok = shadow_issues.is_empty();
    let cross_ok = cross_issues.is_empty();
    let mut twin_proved = Vec::new();
    let mut shadow_proved = Vec::new();
    let mut not_proved = Vec::new();
    if twin_ok {
        twin_proved.push(format!(
            "twin: regression run {} passed on Stage (console clean, no prompts or notifications, no unexplained machine-state changes)",
            twin.run_id
        ));
    } else {
        not_proved.push(String::from("twin: regression run not proved"));
    }
    if shadow_ok {
        shadow_proved.push(format!(
            "shadow: hidden real-panel run {} passed ({} physical_panel_checks, {}, no watcher violations, no frontmost hijack)",
            shadow.run_id,
            shadow.physical_panel_checks.len(),
            SHADOW_BADGE
        ));
    } else {
        not_proved.push(String::from("shadow: physical-panel run not proved"));
    }
    if !cross_ok {
        not_proved.push(String::from(
            "composite: twin and shadow identity/freshness not matched",
        ));
    }

    let overall = if problems.is_empty() {
        CompositeOverall::Certified
    } else {
        CompositeOverall::Failed
    };
    CompositeVerdict {
        overall,
        app_commit,
        app_binary_sha256,
        twin_run_id,
        shadow_run_id,
        twin_proved,
        shadow_proved,
        not_proved,
        problems,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shadow::PanelCheck;

    const T: u64 = 1_800_000_000_000;

    fn twin() -> TwinEvidence {
        TwinEvidence {
            run_id: String::from("twin-1"),
            app_commit: String::from("abc123"),
            app_binary_sha256: String::from("deadbeef"),
            rc: 0,
            console_verdict: String::from("clean"),
            stage_notifications_onscreen: false,
            stage_prompts_during: 0,
            machine_state_changes: Vec::new(),
            finished_at_unix_ms: T,
        }
    }

    fn shadow() -> ShadowVerdict {
        ShadowVerdict {
            kind: SHADOW_KIND.to_owned(),
            run_id: String::from("shadow-1"),
            app_commit: String::from("abc123"),
            app_binary_sha256: String::from("deadbeef"),
            consent: String::from("owner approved"),
            badge: SHADOW_BADGE.to_owned(),
            rc: 0,
            console_verdict: String::from("clean"),
            watcher_violations: 0,
            frontmost_hijacked: false,
            physical_panel_checks: vec![
                PanelCheck {
                    name: String::from("notch_geometry"),
                    passed: true,
                    detail: String::new(),
                },
                PanelCheck {
                    name: String::from("promotion_pacing"),
                    passed: true,
                    detail: String::from("120 Hz"),
                },
            ],
            finished_at_unix_ms: T + 60_000,
            notes: Vec::new(),
        }
    }

    fn policy() -> ComposePolicy {
        ComposePolicy {
            max_age_secs: 24 * 60 * 60,
        }
    }

    fn verdict(twin: Option<&TwinEvidence>, shadow: Option<&ShadowVerdict>) -> CompositeVerdict {
        compose(twin, shadow, &policy())
    }

    #[test]
    fn both_clean_halves_certify_with_attribution() {
        let (twin, shadow) = (twin(), shadow());
        let out = verdict(Some(&twin), Some(&shadow));
        assert_eq!(out.overall, CompositeOverall::Certified);
        assert_eq!(out.app_commit, "abc123");
        assert_eq!(out.app_binary_sha256, "deadbeef");
        assert_eq!(out.twin_run_id, "twin-1");
        assert_eq!(out.shadow_run_id, "shadow-1");
        assert_eq!(out.twin_proved.len(), 1);
        assert!(out.twin_proved[0].contains("twin:"));
        assert_eq!(out.shadow_proved.len(), 1);
        assert!(out.shadow_proved[0].contains("shadow:"));
        assert!(out.shadow_proved[0].contains(SHADOW_BADGE));
        assert!(out.not_proved.is_empty());
        assert!(out.problems.is_empty());
    }

    #[test]
    fn missing_either_half_is_incomplete_never_certified() {
        let (twin, shadow) = (twin(), shadow());
        for (t, s, missing) in [
            (None, Some(&shadow), "twin evidence"),
            (Some(&twin), None, "shadow evidence"),
            (None, None, ""),
        ] {
            let out = verdict(t, s);
            assert_eq!(out.overall, CompositeOverall::Incomplete);
            assert!(out.twin_proved.is_empty());
            assert!(out.shadow_proved.is_empty());
            if !missing.is_empty() {
                assert!(
                    out.not_proved.iter().any(|x| x.contains(missing)),
                    "{out:?}"
                );
                assert!(out.problems.iter().any(|x| x.contains(missing)), "{out:?}");
            } else {
                assert_eq!(out.not_proved.len(), 2);
                assert_eq!(out.problems.len(), 2);
            }
        }
    }

    #[test]
    fn mismatched_or_empty_identity_is_failed() {
        let mut cases = Vec::new();
        let mut t = twin();
        t.app_commit = "other".to_owned();
        cases.push((t, shadow(), "app_commit mismatch"));
        let mut s = shadow();
        s.app_binary_sha256 = "other".to_owned();
        cases.push((twin(), s, "app_binary_sha256 mismatch"));
        let mut t = twin();
        t.app_commit = "  ".to_owned();
        cases.push((t, shadow(), "twin app_commit is empty"));
        let mut s = shadow();
        s.app_commit = String::new();
        cases.push((twin(), s, "shadow app_commit is empty"));
        let mut t = twin();
        t.app_binary_sha256 = String::new();
        cases.push((t, shadow(), "twin app_binary_sha256 is empty"));
        let mut s = shadow();
        s.app_binary_sha256 = String::new();
        cases.push((twin(), s, "shadow app_binary_sha256 is empty"));
        for (t, s, needle) in cases {
            let out = compose(Some(&t), Some(&s), &policy());
            assert_eq!(out.overall, CompositeOverall::Failed, "{needle}");
            assert!(out.problems.iter().any(|p| p.contains(needle)), "{out:?}");
            assert!(!out.not_proved.is_empty());
        }
    }

    #[test]
    fn age_skew_over_policy_is_failed_and_at_limit_passes() {
        let (twin, mut shadow) = (twin(), shadow());
        shadow.finished_at_unix_ms = twin.finished_at_unix_ms + 24 * 60 * 60 * 1000;
        assert_eq!(
            compose(Some(&twin), Some(&shadow), &policy()).overall,
            CompositeOverall::Certified
        );
        shadow.finished_at_unix_ms += 1;
        let out = compose(Some(&twin), Some(&shadow), &policy());
        assert_eq!(out.overall, CompositeOverall::Failed);
        assert!(out.problems.iter().any(|p| p.contains("age skew")));
        shadow.finished_at_unix_ms = 0;
        let out = compose(Some(&twin), Some(&shadow), &policy());
        assert_eq!(out.overall, CompositeOverall::Failed);
        assert!(out
            .problems
            .iter()
            .any(|p| p.contains("finished_at_unix_ms")));
    }

    #[test]
    fn every_twin_guard_failure_is_failed() {
        let (_, shadow) = (twin(), shadow());
        let mut cases = Vec::new();
        let mut t = twin();
        t.rc = 1;
        cases.push((t, "twin rc is 1"));
        let mut t = twin();
        t.console_verdict = "attention".to_owned();
        cases.push((t, "twin console_verdict"));
        let mut t = twin();
        t.stage_notifications_onscreen = true;
        cases.push((t, "notifications onscreen"));
        let mut t = twin();
        t.stage_prompts_during = 2;
        cases.push((t, "2 stage prompt"));
        let mut t = twin();
        t.machine_state_changes = vec![MachineStateChange {
            key: "volume".to_owned(),
            before: "100".to_owned(),
            after: "38".to_owned(),
            explained: false,
        }];
        cases.push((t, "unexplained machine_state_changes"));
        for (t, needle) in cases {
            let out = compose(Some(&t), Some(&shadow), &policy());
            assert_eq!(out.overall, CompositeOverall::Failed, "{needle}");
            assert!(out.problems.iter().any(|p| p.contains(needle)), "{out:?}");
            assert!(out.twin_proved.is_empty());
            assert!(out.not_proved.iter().any(|n| n.contains("twin")));
        }
    }

    #[test]
    fn explained_machine_state_changes_do_not_block_certification() {
        let mut t = twin();
        t.machine_state_changes = vec![MachineStateChange {
            key: "volume".to_owned(),
            before: "100".to_owned(),
            after: "38".to_owned(),
            explained: true,
        }];
        let s = shadow();
        let out = compose(Some(&t), Some(&s), &policy());
        assert_eq!(out.overall, CompositeOverall::Certified);
    }

    #[test]
    fn every_shadow_guard_failure_is_failed() {
        let twin = twin();
        let mut cases = Vec::new();
        let mut s = shadow();
        s.kind = "twin".to_owned();
        cases.push((s, "shadow kind"));
        let mut s = shadow();
        s.badge = "isolated".to_owned();
        cases.push((s, "shadow badge"));
        let mut s = shadow();
        s.consent = "no".to_owned();
        cases.push((s, "shadow consent"));
        let mut s = shadow();
        s.rc = 2;
        cases.push((s, "shadow rc is 2"));
        let mut s = shadow();
        s.console_verdict = "attention".to_owned();
        cases.push((s, "shadow console_verdict"));
        let mut s = shadow();
        s.watcher_violations = 1;
        cases.push((s, "hidden-watcher violation"));
        let mut s = shadow();
        s.frontmost_hijacked = true;
        cases.push((s, "frontmost_hijacked"));
        let mut s = shadow();
        s.physical_panel_checks.clear();
        cases.push((s, "no physical_panel_checks"));
        let mut s = shadow();
        s.physical_panel_checks.push(PanelCheck {
            name: String::from("notch_geometry"),
            passed: false,
            detail: String::from("cutout clipped"),
        });
        cases.push((s, "notch_geometry (cutout clipped)"));
        for (s, needle) in cases {
            let out = compose(Some(&twin), Some(&s), &policy());
            assert_eq!(out.overall, CompositeOverall::Failed, "{needle}");
            assert!(out.problems.iter().any(|p| p.contains(needle)), "{out:?}");
            assert!(out.shadow_proved.is_empty());
            assert!(out.not_proved.iter().any(|n| n.contains("shadow")));
        }
    }

    #[test]
    fn serde_round_trip_and_overall_names() {
        let (twin, shadow) = (twin(), shadow());
        let out = compose(Some(&twin), Some(&shadow), &policy());
        let json = serde_json::to_string(&out).expect("serialize");
        let back: CompositeVerdict = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, out);
        assert!(json.contains("\"overall\":\"certified\""));
        let failed = compose(None, Some(&shadow), &policy());
        assert_eq!(
            serde_json::to_value(failed.overall).expect("overall"),
            serde_json::json!("incomplete")
        );
    }
    fn temp_json(name: &str, text: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "stage-compose-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("verdict.json");
        std::fs::write(&path, text).expect("write verdict");
        path
    }

    const REAL_STAGE_VERDICT: &str = r#"{
        "bundle": "/home/alice/.local/share/stage/evidence/runs/20261219-115830-glance-away-gate",
        "console_diff": {"ended": 0, "ended_mb": 0, "extra_copies": [], "restarted": [], "started": 1, "started_mb": 9, "top_started": ["warmd_agent 9MB"]},
        "console_verdict": "clean",
        "console_watchdog": {"alive": true, "verdict": "clean", "problems": []},
        "ended": 1797658730,
        "job_id": "20261219-115852-glance-away-gate",
        "machine_state_changes": [{"key": "volume", "before": "38", "after": "88"}],
        "name": "glance-away-gate",
        "rc": 0,
        "stage_notifications_onscreen": false,
        "stage_prompts_before": 0,
        "stage_prompts_during": 0,
        "started": 1797657500
    }"#;

    #[test]
    fn loads_real_stage_verdict_json_and_bundle_directory_with_overrides() {
        let path = temp_json("real", REAL_STAGE_VERDICT);
        let dir = path.parent().expect("parent").to_path_buf();
        for candidate in [&path, &dir] {
            let ev = load_twin_evidence(candidate, Some("8e3593f"), Some("testsha"))
                .expect("load real verdict");
            assert_eq!(ev.run_id, "20261219-115852-glance-away-gate");
            assert_eq!(ev.app_commit, "8e3593f");
            assert_eq!(ev.app_binary_sha256, "testsha");
            assert_eq!(ev.rc, 0);
            assert_eq!(ev.console_verdict, "clean");
            assert!(!ev.stage_notifications_onscreen);
            assert_eq!(ev.stage_prompts_during, 0);
            assert_eq!(ev.finished_at_unix_ms, 1_797_658_730_000);
            assert_eq!(ev.machine_state_changes.len(), 1);
            assert_eq!(ev.machine_state_changes[0].key, "volume");
            assert!(!ev.machine_state_changes[0].explained);
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn real_verdict_without_job_id_uses_bundle_as_run_id() {
        let text = r#"{
            "bundle": "/tmp/stage-bundle-name",
            "console_verdict": "clean",
            "ended": 100,
            "rc": 0
        }"#;
        let path = temp_json("bundle-name", text);
        let ev = load_twin_evidence(&path, None, None).expect("fallback bundle");
        assert_eq!(ev.run_id, "/tmp/stage-bundle-name");
        assert_eq!(ev.finished_at_unix_ms, 100_000);
        assert_eq!(ev.app_commit, "");
        assert_eq!(ev.app_binary_sha256, "");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn direct_twin_evidence_json_is_not_overwritten_by_overrides() {
        use crate::composite::MachineStateChange;
        let direct = TwinEvidence {
            run_id: String::from("twin-direct"),
            app_commit: String::from("abc123"),
            app_binary_sha256: String::from("sha-direct"),
            rc: 0,
            console_verdict: String::from("clean"),
            stage_notifications_onscreen: false,
            stage_prompts_during: 0,
            machine_state_changes: vec![MachineStateChange {
                key: String::from("volume"),
                before: String::from("38"),
                after: String::from("88"),
                explained: true,
            }],
            finished_at_unix_ms: 42,
        };
        let path = temp_json("direct", &serde_json::to_string(&direct).expect("json"));
        let loaded =
            load_twin_evidence(&path, Some("override"), Some("override-sha")).expect("load direct");
        assert_eq!(loaded, direct);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn load_twin_evidence_reports_missing_and_malformed_files() {
        let missing = std::env::temp_dir().join("stage-compose-does-not-exist/verdict.json");
        let error = load_twin_evidence(&missing, None, None).expect_err("missing");
        assert!(error.contains("read twin evidence"), "{error}");
        let path = temp_json("bad", "{not json");
        let error = load_twin_evidence(&path, None, None).expect_err("malformed");
        assert!(error.contains("parse twin evidence"), "{error}");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort and has no error channel"
        )]
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }
}
