//! Declarative multi-stage registry and lifecycle state machine at
//! `<evidence_root>/stages.json`, with atomic tmp+rename writes.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::profile::{validate_profile, StageKind, StageProfile};
use crate::{Config, Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageLifecycleState {
    Created,
    Running,
    Stopped,
    Resetting,
    Tainted,
    Destroyed,
}

impl StageLifecycleState {
    pub fn as_str(self) -> &'static str {
        match self {
            StageLifecycleState::Created => "created",
            StageLifecycleState::Running => "running",
            StageLifecycleState::Stopped => "stopped",
            StageLifecycleState::Resetting => "resetting",
            StageLifecycleState::Tainted => "tainted",
            StageLifecycleState::Destroyed => "destroyed",
        }
    }
}

impl fmt::Display for StageLifecycleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StageLifecycleState {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "created" => Ok(StageLifecycleState::Created),
            "running" => Ok(StageLifecycleState::Running),
            "stopped" => Ok(StageLifecycleState::Stopped),
            "resetting" => Ok(StageLifecycleState::Resetting),
            "tainted" => Ok(StageLifecycleState::Tainted),
            "destroyed" => Ok(StageLifecycleState::Destroyed),
            other => Err(format!(
                "unknown stage state '{other}' (expected created, running, stopped, resetting, tainted or destroyed)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageRecord {
    pub name: String,
    pub account: String,
    pub uid: u32,
    pub kind: StageKind,
    pub profile_hash: String,
    pub estimated_rss_mb: u64,
    pub admin: bool,
    pub badges: Vec<String>,
    pub state: StageLifecycleState,
    pub golden_home_tag: String,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default)]
    pub last_error: Option<String>,
    pub profile: StageProfile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcurrencyCheck {
    pub ok: bool,
    pub running_count: usize,
    pub running_rss_mb: u64,
    pub max_safe_rss_mb: u64,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

/// The registry lives beside evidence under the evidence root.
pub fn registry_path(cfg: &Config) -> PathBuf {
    cfg.evidence_root().join("stages.json")
}

fn read_stages(path: &Path) -> Result<Vec<StageRecord>> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str::<Vec<StageRecord>>(&text)
            .map_err(|error| Error::Config(format!("registry {}: {error}", path.display()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(Error::Io(error)),
    }
}

fn write_stages(path: &Path, stages: &[StageRecord]) -> Result<()> {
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
            .unwrap_or_else(|| String::from("stages.json")),
        std::process::id(),
        nanos
    ));
    let json = serde_json::to_string_pretty(stages)
        .map_err(|error| Error::Config(format!("registry json: {error}")))?;
    std::fs::write(&tmp, json)?;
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

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn validate_uid(uid: u32) -> std::result::Result<(), String> {
    if uid < 502 {
        return Err(format!(
            "uid {uid} is below 502 (console uid 501 and system uids are protected by R1)"
        ));
    }
    Ok(())
}

fn validate_account(account: &str) -> std::result::Result<(), String> {
    if account.is_empty() {
        return Err(String::from("stage account name must not be empty"));
    }
    if !valid_identifier(account) {
        return Err(format!(
            "stage account name '{account}' must match [a-z0-9_-]+"
        ));
    }
    Ok(())
}

fn check_active_conflicts(
    stages: &[StageRecord],
    name: &str,
    account: &str,
    uid: u32,
) -> std::result::Result<(), Vec<String>> {
    let mut problems = Vec::new();
    for stage in stages {
        if stage.state == StageLifecycleState::Destroyed {
            continue;
        }
        if stage.name == name {
            problems.push(format!(
                "stage name '{name}' is already used by an active stage"
            ));
        }
        if stage.account == account {
            problems.push(format!(
                "stage account '{account}' is already used by an active stage"
            ));
        }
        if stage.uid == uid {
            problems.push(format!(
                "stage uid {uid} is already used by active stage '{}'",
                stage.name
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

fn register_with_validation(
    path: &Path,
    profile: &StageProfile,
    account: &str,
    uid: u32,
    now_unix: u64,
) -> Result<StageRecord> {
    let validation = validate_profile(profile);
    if !validation.ok {
        return Err(Error::Refused(validation.errors));
    }
    if let Err(problem) = validate_uid(uid) {
        return Err(Error::Refused(vec![problem]));
    }
    if let Err(problem) = validate_account(account) {
        return Err(Error::Refused(vec![problem]));
    }
    let mut stages = read_stages(path)?;
    if let Err(problems) = check_active_conflicts(&stages, &profile.name, account, uid) {
        return Err(Error::Refused(problems));
    }
    let golden_home_tag = format!("golden-{}", &validation.profile_hash[..12]);
    let record = StageRecord {
        name: profile.name.clone(),
        account: account.to_owned(),
        uid,
        kind: profile.kind,
        profile_hash: validation.profile_hash,
        estimated_rss_mb: validation.estimated_rss_mb,
        admin: profile.admin,
        badges: validation.badges,
        state: StageLifecycleState::Created,
        golden_home_tag,
        created_at_unix: now_unix,
        updated_at_unix: now_unix,
        last_error: None,
        profile: profile.clone(),
    };
    stages.push(record.clone());
    write_stages(path, &stages)?;
    Ok(record)
}

pub fn register_stage(
    path: &Path,
    profile: &StageProfile,
    account: &str,
    uid: u32,
    now_unix: u64,
) -> Result<StageRecord> {
    register_with_validation(path, profile, account, uid, now_unix)
}

/// Clone a stage from the source's validated profile and golden-home tag only. The cloned
/// profile is renamed to `new_name` and revalidated; the source's `golden_home_tag` is reused
/// because the new stage boots from the same golden-home snapshot.
pub fn clone_stage(
    path: &Path,
    source_name: &str,
    new_name: &str,
    new_account: &str,
    new_uid: u32,
    now_unix: u64,
) -> Result<StageRecord> {
    let stages = read_stages(path)?;
    let source = stages
        .iter()
        .find(|stage| stage.name == source_name)
        .ok_or_else(|| Error::Config(format!("stage '{source_name}' not found")))?;
    if source.state == StageLifecycleState::Destroyed {
        return Err(Error::Refused(vec![format!(
            "cannot clone destroyed stage '{source_name}'"
        )]));
    }
    let source_validation = validate_profile(&source.profile);
    if !source_validation.ok {
        return Err(Error::Refused(source_validation.errors));
    }
    let mut cloned_profile = source.profile.clone();
    cloned_profile.name = new_name.to_owned();
    let validation = validate_profile(&cloned_profile);
    if !validation.ok {
        return Err(Error::Refused(validation.errors));
    }
    if let Err(problem) = validate_uid(new_uid) {
        return Err(Error::Refused(vec![problem]));
    }
    if let Err(problem) = validate_account(new_account) {
        return Err(Error::Refused(vec![problem]));
    }
    if let Err(problems) = check_active_conflicts(&stages, new_name, new_account, new_uid) {
        return Err(Error::Refused(problems));
    }
    let record = StageRecord {
        name: new_name.to_owned(),
        account: new_account.to_owned(),
        uid: new_uid,
        kind: cloned_profile.kind,
        profile_hash: validation.profile_hash,
        estimated_rss_mb: validation.estimated_rss_mb,
        admin: cloned_profile.admin,
        badges: validation.badges,
        state: StageLifecycleState::Created,
        golden_home_tag: source.golden_home_tag.clone(),
        created_at_unix: now_unix,
        updated_at_unix: now_unix,
        last_error: None,
        profile: cloned_profile,
    };
    let mut updated = stages;
    updated.push(record.clone());
    write_stages(path, &updated)?;
    Ok(record)
}

fn valid_transition(from: StageLifecycleState, to: StageLifecycleState) -> bool {
    use StageLifecycleState::{Created, Destroyed, Resetting, Running, Stopped, Tainted};
    matches!(
        (from, to),
        (Created, Running | Destroyed)
            | (Running, Stopped | Tainted | Resetting)
            | (Stopped, Running | Resetting | Destroyed)
            | (Tainted, Resetting | Stopped | Destroyed)
            | (Resetting, Stopped | Running)
    )
}

pub fn transition_stage(
    path: &Path,
    name: &str,
    target: StageLifecycleState,
    reason: &str,
    now_unix: u64,
) -> Result<StageRecord> {
    let mut stages = read_stages(path)?;
    let Some(index) = stages.iter().position(|stage| stage.name == name) else {
        return Err(Error::Config(format!("stage '{name}' not found")));
    };
    let current = stages[index].state;
    if !valid_transition(current, target) {
        return Err(Error::Refused(vec![format!(
            "invalid stage transition for '{name}': {} -> {}",
            current.as_str(),
            target.as_str()
        )]));
    }
    stages[index].state = target;
    stages[index].updated_at_unix = now_unix;
    stages[index].last_error = if target == StageLifecycleState::Tainted {
        Some(reason.trim().to_owned())
    } else {
        None
    };
    let updated = stages[index].clone();
    write_stages(path, &stages)?;
    Ok(updated)
}

pub fn list_stages(path: &Path, include_destroyed: bool) -> Result<Vec<StageRecord>> {
    let stages = read_stages(path)?;
    Ok(stages
        .into_iter()
        .filter(|stage| include_destroyed || stage.state != StageLifecycleState::Destroyed)
        .collect())
}

pub fn get_stage(path: &Path, name: &str) -> Result<StageRecord> {
    let stages = read_stages(path)?;
    stages
        .into_iter()
        .find(|stage| stage.name == name)
        .ok_or_else(|| Error::Config(format!("stage '{name}' not found")))
}

pub fn check_concurrency_budget(path: &Path, host_ram_gb: u64) -> Result<ConcurrencyCheck> {
    let stages = read_stages(path)?;
    let mut running_count = 0usize;
    let mut running_rss_mb = 0u64;
    for stage in stages {
        if stage.state == StageLifecycleState::Running {
            running_count += 1;
            running_rss_mb = running_rss_mb.saturating_add(stage.estimated_rss_mb);
        }
    }
    let max_safe_rss_mb = host_ram_gb.saturating_mul(1024) / 2;
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    if host_ram_gb == 0 {
        errors.push(String::from("host_ram_gb must be greater than zero"));
    }
    if running_rss_mb > max_safe_rss_mb {
        errors.push(format!(
            "running stages need {running_rss_mb} MB RSS, above the safe budget {max_safe_rss_mb} MB (50% of {host_ram_gb} GB)"
        ));
    } else if max_safe_rss_mb > 0
        && running_rss_mb.saturating_mul(100) > max_safe_rss_mb.saturating_mul(80)
    {
        warnings.push(format!(
            "running stages need {running_rss_mb} MB RSS, above 80% of the safe budget {max_safe_rss_mb} MB"
        ));
    }
    Ok(ConcurrencyCheck {
        ok: errors.is_empty(),
        running_count,
        running_rss_mb,
        max_safe_rss_mb,
        warnings,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{preset_profile, Preset};

    fn temp_path(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "stage-registry-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).expect("temp dir");
        root.join("stages.json")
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
    fn registry_path_is_under_evidence_root() {
        let root = std::env::temp_dir().join(format!("stage-registry-cfg-{}", std::process::id()));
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
        assert_eq!(registry_path(&cfg), root.join("stages.json"));
    }

    #[test]
    fn register_stage_validates_profile_uid_account_duplicates_and_sets_fields() {
        let path = temp_path("register");
        let mut bad_profile = preset_profile("bad", StageKind::Twin, Preset::Custom);
        bad_profile.enabled_toggles = vec!["wifi".to_owned()];
        let error =
            register_stage(&path, &bad_profile, "stage-a", 502, 100).expect_err("invalid profile");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");

        let lean = preset_profile("lean-a", StageKind::Twin, Preset::Lean);
        for uid in [0, 501] {
            let error = register_stage(&path, &lean, "stage-a", uid, 100).expect_err("uid < 502");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");
        }
        for account in ["", "Bad Name", "stage/a", "Stage"] {
            let error = register_stage(&path, &lean, account, 502, 100).expect_err("bad account");
            assert!(matches!(error, Error::Refused(_)), "{error:?}");
        }

        let record = register_stage(&path, &lean, "stage-a", 502, 100).expect("register");
        let validation = validate_profile(&lean);
        assert_eq!(record.name, "lean-a");
        assert_eq!(record.account, "stage-a");
        assert_eq!(record.uid, 502);
        assert_eq!(record.kind, StageKind::Twin);
        assert_eq!(record.profile_hash, validation.profile_hash);
        assert_eq!(record.estimated_rss_mb, 1650);
        assert!(!record.admin);
        assert!(record.badges.is_empty());
        assert_eq!(record.state, StageLifecycleState::Created);
        assert_eq!(
            record.golden_home_tag,
            format!("golden-{}", &validation.profile_hash[..12])
        );
        assert_eq!(record.created_at_unix, 100);
        assert_eq!(record.updated_at_unix, 100);
        assert_eq!(record.last_error, None);
        assert_eq!(record.profile, lean);

        // Shadow + admin carry badges.
        let mut shadow_admin = preset_profile("shadow-a", StageKind::Shadow, Preset::Lean);
        shadow_admin.admin = true;
        let shadow = register_stage(&path, &shadow_admin, "stage-shadow", 503, 101)
            .expect("register shadow");
        assert_eq!(
            shadow.badges,
            vec!["hidden, not isolated", "reduced isolation"]
        );
        assert_eq!(shadow.estimated_rss_mb, 0);

        // Duplicate active name/account/uid are refused.
        let error =
            register_stage(&path, &lean, "stage-new", 504, 102).expect_err("duplicate name");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let other = preset_profile("other", StageKind::Twin, Preset::Lean);
        let error =
            register_stage(&path, &other, "stage-a", 504, 102).expect_err("duplicate account");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let error =
            register_stage(&path, &other, "stage-new", 502, 102).expect_err("duplicate uid");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");

        let listed = list_stages(&path, false).expect("list");
        assert_eq!(listed.len(), 2);
        assert_eq!(get_stage(&path, "lean-a").expect("get").account, "stage-a");
        assert!(get_stage(&path, "missing").is_err());

        let entries: Vec<String> = std::fs::read_dir(path.parent().expect("parent"))
            .expect("dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["stages.json"], "no temp files remain");
        cleanup(&path);
    }

    #[test]
    fn clone_copies_source_profile_and_golden_tag_and_refuses_bad_sources() {
        let path = temp_path("clone");
        let lean = preset_profile("source", StageKind::Twin, Preset::Realistic);
        let source = register_stage(&path, &lean, "stage-src", 502, 100).expect("source");

        let cloned = clone_stage(&path, "source", "copy", "stage-copy", 503, 101).expect("clone");
        assert_eq!(cloned.name, "copy");
        assert_eq!(cloned.account, "stage-copy");
        assert_eq!(cloned.uid, 503);
        assert_eq!(cloned.kind, source.kind);
        assert_eq!(cloned.estimated_rss_mb, source.estimated_rss_mb);
        assert_eq!(cloned.admin, source.admin);
        assert_eq!(cloned.badges, source.badges);
        assert_eq!(cloned.state, StageLifecycleState::Created);
        assert_eq!(cloned.golden_home_tag, source.golden_home_tag);
        assert_eq!(cloned.created_at_unix, 101);
        assert_eq!(cloned.profile.name, "copy");
        let validation = validate_profile(&cloned.profile);
        assert!(validation.ok);
        assert_eq!(cloned.profile_hash, validation.profile_hash);

        let error = clone_stage(&path, "source", "copy", "stage-dup", 504, 102)
            .expect_err("duplicate name");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let error = clone_stage(&path, "source", "copy2", "stage-src", 504, 102)
            .expect_err("duplicate account");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let error = clone_stage(&path, "source", "copy2", "stage-dup", 502, 102)
            .expect_err("duplicate uid");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let error =
            clone_stage(&path, "source", "copy2", "stage-dup2", 501, 102).expect_err("uid < 502");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let error = clone_stage(&path, "source", "Bad Name", "stage-dup2", 504, 102)
            .expect_err("bad new name");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");

        transition_stage(&path, "source", StageLifecycleState::Running, "start", 110)
            .expect("running");
        transition_stage(
            &path,
            "source",
            StageLifecycleState::Tainted,
            "watchdog",
            111,
        )
        .expect("tainted");
        // Only Destroyed sources are refused for cloning; a tainted source can still clone
        // its golden home + validated profile.
        clone_stage(
            &path,
            "source",
            "from-tainted",
            "stage-taint-clone",
            505,
            112,
        )
        .expect("tainted source clone");
        transition_stage(&path, "source", StageLifecycleState::Stopped, "stop", 113)
            .expect("stopped");
        transition_stage(
            &path,
            "source",
            StageLifecycleState::Destroyed,
            "retire",
            114,
        )
        .expect("destroyed");
        let error = clone_stage(&path, "source", "after", "stage-after", 506, 115)
            .expect_err("destroyed source");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");

        // A tampered/invalid source profile is refused even before Destroyed.
        let mut stages = read_stages(&path).expect("read");
        if let Some(entry) = stages.iter_mut().find(|stage| stage.name == "copy") {
            entry.profile.enabled_toggles = vec!["wifi".to_owned()];
        }
        write_stages(&path, &stages).expect("write tampered");
        let error = clone_stage(&path, "copy", "tampered-clone", "stage-bad", 507, 116)
            .expect_err("tampered source");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        cleanup(&path);
    }

    #[test]
    fn transitions_enforce_the_state_machine_and_persist_reasons() {
        let path = temp_path("transitions");
        let profile = preset_profile("machine", StageKind::Twin, Preset::Lean);
        register_stage(&path, &profile, "stage-machine", 502, 100).expect("register");

        // Invalid from Created.
        for target in [
            StageLifecycleState::Stopped,
            StageLifecycleState::Resetting,
            StageLifecycleState::Tainted,
            StageLifecycleState::Created,
        ] {
            let error =
                transition_stage(&path, "machine", target, "bad", 101).expect_err("invalid");
            assert!(matches!(error, Error::Refused(_)), "{target}: {error:?}");
        }

        let running = transition_stage(&path, "machine", StageLifecycleState::Running, "up", 102)
            .expect("running");
        assert_eq!(running.state, StageLifecycleState::Running);
        assert_eq!(running.updated_at_unix, 102);
        assert_eq!(running.last_error, None);

        let tainted = transition_stage(
            &path,
            "machine",
            StageLifecycleState::Tainted,
            "watchdog violation",
            103,
        )
        .expect("tainted");
        assert_eq!(tainted.last_error.as_deref(), Some("watchdog violation"));
        let error = transition_stage(
            &path,
            "machine",
            StageLifecycleState::Running,
            "skip reset",
            104,
        )
        .expect_err("tainted cannot run directly");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");

        let resetting = transition_stage(
            &path,
            "machine",
            StageLifecycleState::Resetting,
            "reset",
            105,
        )
        .expect("resetting");
        assert_eq!(resetting.last_error, None);
        let error = transition_stage(&path, "machine", StageLifecycleState::Destroyed, "no", 106)
            .expect_err("resetting cannot destroy");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let stopped = transition_stage(
            &path,
            "machine",
            StageLifecycleState::Stopped,
            "reset failed",
            106,
        )
        .expect("resetting -> stopped");
        assert_eq!(stopped.state, StageLifecycleState::Stopped);
        let error = transition_stage(&path, "machine", StageLifecycleState::Tainted, "bad", 107)
            .expect_err("stopped cannot taint");
        assert!(matches!(error, Error::Refused(_)), "{error:?}");
        let destroyed = transition_stage(
            &path,
            "machine",
            StageLifecycleState::Destroyed,
            "retire",
            108,
        )
        .expect("destroyed");
        assert_eq!(destroyed.state, StageLifecycleState::Destroyed);
        for target in [
            StageLifecycleState::Created,
            StageLifecycleState::Running,
            StageLifecycleState::Stopped,
            StageLifecycleState::Resetting,
            StageLifecycleState::Tainted,
            StageLifecycleState::Destroyed,
        ] {
            let error = transition_stage(&path, "machine", target, "dead", 109)
                .expect_err("destroyed refuses everything");
            assert!(matches!(error, Error::Refused(_)), "{target}: {error:?}");
        }
        assert_eq!(
            list_stages(&path, false).expect("active").len(),
            0,
            "destroyed excluded by default"
        );
        assert_eq!(list_stages(&path, true).expect("all").len(), 1);
        assert_eq!(
            get_stage(&path, "machine").expect("get destroyed").state,
            StageLifecycleState::Destroyed
        );
        assert!(
            transition_stage(&path, "missing", StageLifecycleState::Running, "x", 110).is_err()
        );
        cleanup(&path);
    }

    #[test]
    fn destroyed_names_accounts_and_uids_can_be_reused() {
        let path = temp_path("reuse");
        let first = preset_profile("reuse-a", StageKind::Twin, Preset::Lean);
        register_stage(&path, &first, "stage-reuse", 510, 100).expect("first");
        transition_stage(
            &path,
            "reuse-a",
            StageLifecycleState::Destroyed,
            "retire",
            101,
        )
        .expect("destroy");
        let second = preset_profile("reuse-b", StageKind::Twin, Preset::Lean);
        let reused =
            register_stage(&path, &second, "stage-reuse", 510, 102).expect("reuse after destroy");
        assert_eq!(reused.uid, 510);
        cleanup(&path);
    }

    #[test]
    fn concurrency_budget_sums_running_stages_and_flags_warnings_and_errors() {
        let path = temp_path("budget");
        let empty = check_concurrency_budget(&path, 16).expect("empty");
        assert!(empty.ok);
        assert_eq!(empty.running_count, 0);
        assert_eq!(empty.running_rss_mb, 0);
        assert_eq!(empty.max_safe_rss_mb, 8192);
        assert!(empty.warnings.is_empty());
        assert!(empty.errors.is_empty());

        let profile_a = preset_profile("run-a", StageKind::Twin, Preset::Lean);
        let profile_b = preset_profile("run-b", StageKind::Twin, Preset::Lean);
        let profile_c = preset_profile("run-c", StageKind::Twin, Preset::Lean);
        register_stage(&path, &profile_a, "stage-a", 520, 100).expect("a");
        register_stage(&path, &profile_b, "stage-b", 521, 101).expect("b");
        register_stage(&path, &profile_c, "stage-c", 522, 102).expect("c");
        transition_stage(&path, "run-a", StageLifecycleState::Running, "up", 103).expect("run a");
        transition_stage(&path, "run-b", StageLifecycleState::Running, "up", 104).expect("run b");
        // run-c stays Created and is not counted.
        let check = check_concurrency_budget(&path, 16).expect("budget");
        assert!(check.ok);
        assert_eq!(check.running_count, 2);
        assert_eq!(check.running_rss_mb, 3300);
        assert_eq!(check.max_safe_rss_mb, 8192);
        assert!(check.warnings.is_empty());
        assert!(check.errors.is_empty());

        // 8 GB -> safe 4096; 3300 is above 80% (3276.8) -> warning only.
        let warning = check_concurrency_budget(&path, 8).expect("warning budget");
        assert!(warning.ok);
        assert_eq!(warning.max_safe_rss_mb, 4096);
        assert_eq!(warning.warnings.len(), 1);
        assert!(warning.warnings[0].contains("80%"));
        assert!(warning.errors.is_empty());

        // 4 GB -> safe 2048; 3300 exceeds it -> error.
        let error = check_concurrency_budget(&path, 4).expect("error budget");
        assert!(!error.ok);
        assert_eq!(error.max_safe_rss_mb, 2048);
        assert_eq!(error.errors.len(), 1);
        assert!(error.errors[0].contains("above the safe budget 2048 MB"));

        transition_stage(&path, "run-a", StageLifecycleState::Stopped, "stop", 105)
            .expect("stop a");
        let after = check_concurrency_budget(&path, 16).expect("after stop");
        assert_eq!(after.running_count, 1);
        assert_eq!(after.running_rss_mb, 1650);

        let zero = check_concurrency_budget(&path, 0).expect("zero host");
        assert!(!zero.ok);
        assert!(zero
            .errors
            .iter()
            .any(|error| error.contains("greater than zero")));
        cleanup(&path);
    }
}
