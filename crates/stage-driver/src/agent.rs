//! Server core: bring-up (contract §2.2), per-connection auth and dispatch (§2.4).

use std::path::PathBuf;
use std::sync::Arc;

use stage_core::error::StageError;
use stage_core::redact::Redactor;

use crate::backend::DriverBackend;
use crate::token::Entropy;

pub struct AgentConfig {
    pub run_id: String,
    pub session_id: String,
    pub driver_dir: PathBuf,
    pub journal_path: PathBuf,
    pub euid: u32,
    pub redactor: Redactor,
}

pub struct Agent {}

impl Agent {
    pub fn start(
        _config: AgentConfig,
        _backend: Arc<dyn DriverBackend>,
        _entropy: &dyn Entropy,
    ) -> Result<Agent, StageError> {
        Err(crate::not_implemented("agent start"))
    }

    pub fn close(self) -> Result<(), StageError> {
        Err(crate::not_implemented("agent close"))
    }
}
