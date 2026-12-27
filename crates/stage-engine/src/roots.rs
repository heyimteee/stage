use std::path::{Path, PathBuf};

use stage_core::error::{ErrorCode, Phase, StageError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineRoots {
    pub state_root: PathBuf,
    pub runtime_root: PathBuf,
    pub evidence_root: PathBuf,
    pub run_root_base: PathBuf,
    /// The installed `stage-driver` CLI handed to tests as `$STAGE_DRIVER`; never a per-run copy.
    pub driver_cli: PathBuf,
}

/// Install location of the driver CLI under a stage home (placed there by `stage-install`).
pub const DRIVER_CLI_RELATIVE: &str = "bin/stage-driver";

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

impl EngineRoots {
    pub fn from_env() -> Self {
        if let Some(home) = env_path("STAGE_HOME") {
            return Self {
                state_root: home.join("state"),
                runtime_root: home.join("runtime"),
                evidence_root: home.join("evidence"),
                run_root_base: home.join("runs"),
                driver_cli: home.join(DRIVER_CLI_RELATIVE),
            };
        }
        let user_home = env_path("HOME").unwrap_or_else(|| PathBuf::from("."));
        let state_base =
            env_path("XDG_STATE_HOME").unwrap_or_else(|| user_home.join(".local/state"));
        let data_base = env_path("XDG_DATA_HOME").unwrap_or_else(|| user_home.join(".local/share"));
        let state_root = state_base.join("stage");
        Self {
            run_root_base: state_root.join("runs"),
            runtime_root: stage_platform::paths::default_runtime_root(),
            evidence_root: data_base.join("stage/evidence"),
            driver_cli: data_base.join("stage").join(DRIVER_CLI_RELATIVE),
            state_root,
        }
    }

    pub fn under(root: &Path) -> Self {
        Self {
            state_root: root.join("state"),
            runtime_root: root.join("runtime"),
            evidence_root: root.join("evidence"),
            run_root_base: root.join("runs"),
            driver_cli: root.join(DRIVER_CLI_RELATIVE),
        }
    }

    pub fn host_lease_path(&self) -> PathBuf {
        self.evidence_root.join("host.lease.json")
    }

    pub fn journal_path(&self) -> PathBuf {
        self.state_root.join("journal.jsonl")
    }

    pub fn idempotency_path(&self) -> PathBuf {
        self.state_root.join("idempotency.json")
    }

    pub fn process_ledger_path(&self) -> PathBuf {
        self.state_root.join("processes.jsonl")
    }

    pub fn stage_runtime_path(&self, stage: &str) -> Result<PathBuf, StageError> {
        if !safe_component(stage) {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                format!("invalid stage name '{stage}'"),
            ));
        }
        Ok(self.state_root.join("stages").join(format!("{stage}.json")))
    }

    pub fn run_root(&self, run_id: &str) -> Result<PathBuf, StageError> {
        if !safe_component(run_id) {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                format!("invalid run_id '{run_id}'"),
            ));
        }
        Ok(self.run_root_base.join(run_id))
    }

    pub fn pending_cleanup_dir(&self) -> PathBuf {
        self.evidence_root.join("pending-cleanup")
    }

    pub fn pending_cleanup_path(&self, run_id: &str) -> Result<PathBuf, StageError> {
        if !safe_component(run_id) {
            return Err(StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Preflight,
                format!("invalid run_id '{run_id}'"),
            ));
        }
        Ok(self.pending_cleanup_dir().join(format!("{run_id}.json")))
    }
}

pub fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value.len() <= 128
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}
