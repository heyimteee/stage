use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::{BackendIdentity, OsFingerprint};
use stage_core::mode::{
    self, CapabilityId, EnvironmentMetadata, HostFacts, ModeId, ModeMetadata, ModeObservation,
    ModePlan, RequirementCheck, RuleViolation,
};
use stage_core::observe::Observation;
use stage_core::stagefile::schema::SecretRef;

use crate::supervisor::ProcessSupervisor;

#[derive(Debug, Clone)]
pub struct OpContext {
    pub op_id: String,
    pub run_id: String,
    pub stage: String,
    pub mode: ModeId,
    pub run_root: PathBuf,
}

impl OpContext {
    pub fn new(
        op_id: impl Into<String>,
        run_id: impl Into<String>,
        stage: impl Into<String>,
        mode: ModeId,
        run_root: PathBuf,
    ) -> Self {
        Self {
            op_id: op_id.into(),
            run_id: run_id.into(),
            stage: stage.into(),
            mode,
            run_root,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedMode {
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBinding {
    pub session_id: String,
    pub login_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Readiness {
    pub ready: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerBinding {
    pub generation: u64,
    pub owner_pid: u32,
    pub connected_since: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeardownReport {
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultInfo {
    pub code: ErrorCode,
    pub phase: Phase,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPlan {
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanVerify {
    pub clean: bool,
    pub session_absent: bool,
    pub viewer_absent: bool,
    pub baseline_restored: bool,
    #[serde(default)]
    pub residual: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountStatus {
    pub account: String,
    pub uid: u32,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRequest {
    pub test_id: Option<String>,
    pub attempt: Option<u32>,
    pub selector: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedBytes {
    pub media_type: String,
    pub extension: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperOperation {
    SnapshotBaseline,
    RestoreBaseline,
    VerifyBaseline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperRequest {
    pub op_id: String,
    pub run_id: String,
    pub operation: HelperOperation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperResult {
    pub operation: HelperOperation,
    pub ok: bool,
    pub detail: String,
}

pub trait Clock: Send + Sync {
    fn now_unix(&self) -> u64;
    fn now_unix_ms(&self) -> u64;
    fn sleep_ms(&self, ms: u64);
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0)
    }

    fn now_unix_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

pub trait ProcessProbe: Send + Sync {
    fn alive(&self, pid: u32) -> bool;
    fn start_identity(&self, _pid: u32) -> Option<String> {
        None
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProcessProbe;

fn zombie_process(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some((_, rest)) = stat.rsplit_once(')') {
                if let Some(state) = rest.split_whitespace().next() {
                    return state == "Z" || state == "X";
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .ok()
            .map(|output| {
                String::from_utf8_lossy(&output.stdout)
                    .trim()
                    .starts_with('Z')
            })
            .unwrap_or(false)
    }
}

impl ProcessProbe for SystemProcessProbe {
    fn alive(&self, pid: u32) -> bool {
        let running = std::process::Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        running && !zombie_process(pid)
    }

    fn start_identity(&self, pid: u32) -> Option<String> {
        let output = std::process::Command::new("ps")
            .args(["-o", "lstart=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }
}

pub trait AccountProvider: Send + Sync {
    fn verify_account(&self, ctx: &OpContext) -> Result<AccountStatus, StageError>;
    fn reset_home(&self, ctx: &OpContext) -> Result<(), StageError>;
}

pub trait SessionProvider: Send + Sync {
    fn login(&self, ctx: &OpContext) -> Result<SessionBinding, StageError>;
    fn verify_ready(
        &self,
        ctx: &OpContext,
        session: &SessionBinding,
    ) -> Result<Readiness, StageError>;
    fn logout(&self, ctx: &OpContext, session: &SessionBinding) -> Result<(), StageError>;
    fn verify_absent(&self, ctx: &OpContext) -> Result<bool, StageError>;
}

pub trait ViewerDriver: Send + Sync {
    fn start(&self, ctx: &OpContext, session: &SessionBinding)
        -> Result<ViewerBinding, StageError>;
    fn verify_ready(&self, ctx: &OpContext, viewer: &ViewerBinding) -> Result<(), StageError>;
    fn capture(
        &self,
        ctx: &OpContext,
        viewer: &ViewerBinding,
        request: &CaptureRequest,
    ) -> Result<CapturedBytes, StageError>;
    fn stop(&self, ctx: &OpContext, viewer: &ViewerBinding) -> Result<(), StageError>;
    fn verify_absent(&self, ctx: &OpContext) -> Result<bool, StageError>;
}

pub trait HelperClient: Send + Sync {
    fn invoke(&self, request: &HelperRequest) -> Result<HelperResult, StageError>;
}

pub trait ModeBackend: Send + Sync {
    fn mode(&self) -> ModeId;
    fn observation(&self) -> ModeObservation;
    fn check_plan(&self, plan: &ModePlan) -> Result<(), Vec<RuleViolation>>;
    fn prepare(&self, ctx: &OpContext) -> Result<PreparedMode, StageError>;
    fn acquire_session(
        &self,
        ctx: &OpContext,
        prepared: &PreparedMode,
    ) -> Result<SessionBinding, StageError>;
    fn verify_ready(
        &self,
        ctx: &OpContext,
        session: &SessionBinding,
    ) -> Result<Readiness, StageError>;
    fn start_viewer(
        &self,
        ctx: &OpContext,
        session: &SessionBinding,
    ) -> Result<ViewerBinding, StageError>;
    fn teardown(
        &self,
        ctx: &OpContext,
        session: Option<&SessionBinding>,
    ) -> Result<TeardownReport, StageError>;
    fn recover(&self, ctx: &OpContext, fault: &FaultInfo) -> Result<RecoveryPlan, StageError>;
    fn verify_clean(&self, ctx: &OpContext) -> Result<CleanVerify, StageError>;
    fn metadata(
        &self,
        ctx: &stage_core::error::RunContext,
        environment: &EnvironmentMetadata,
    ) -> Result<ModeMetadata, StageError>;
}

pub trait PlatformInfo: Send + Sync {
    fn backend(&self) -> BackendIdentity;
    fn os_facts(&self) -> Observation<OsFingerprint>;
    fn host_key(&self) -> Observation<String>;
    fn host_facts(&self) -> HostFacts;
}

pub trait SecretsProvider: Send + Sync {
    fn resolve(&self, reference: &SecretRef, project_root: &Path) -> Result<String, StageError>;
}

#[derive(Clone)]
pub struct PlatformBundle {
    pub mode: Arc<dyn ModeBackend>,
    pub account: Arc<dyn AccountProvider>,
    pub session: Arc<dyn SessionProvider>,
    pub viewer: Arc<dyn ViewerDriver>,
    pub helper: Arc<dyn HelperClient>,
    pub clock: Arc<dyn Clock>,
    pub processes: Arc<dyn ProcessSupervisor>,
    pub probe: Arc<dyn ProcessProbe>,
    pub info: Arc<dyn PlatformInfo>,
    pub secrets: Arc<dyn SecretsProvider>,
}

impl PlatformBundle {
    pub fn mode_id(&self) -> ModeId {
        self.mode.mode()
    }
}

pub fn requirements_for_tests(
    profile_requires: &[CapabilityId],
    tests: &[stage_core::stagefile::plan::PlanTest],
    selected: &[String],
) -> mode::RequirementSet {
    let mut requirements = mode::RequirementSet::default();
    requirements.extend(profile_requires.iter().copied());
    for test in tests {
        if selected.is_empty() || selected.iter().any(|name| name == &test.name) {
            requirements.extend(test.requires.iter().copied());
        }
    }
    requirements
}

pub fn missing_capabilities_error(mode: ModeId, check: &RequirementCheck) -> StageError {
    let all: Vec<&mode::MissingCapability> =
        check.missing.iter().chain(check.unprobed.iter()).collect();
    let code = if check.missing.is_empty() && !check.unprobed.is_empty() {
        ErrorCode::CapabilityModeUnavailable
    } else {
        ErrorCode::CapabilityMissing
    };
    let mut error = StageError::new(
        code,
        Phase::Preflight,
        format!(
            "mode '{mode}' is missing required capabilities: {}",
            all.iter()
                .map(|item| item.capability.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    error.details = serde_json::json!({
        "mode": mode,
        "missing": check.missing
            .iter()
            .map(|item| serde_json::json!({
                "capability": item.capability,
                "reason": item.reason,
                "reason_code": item.reason_code,
                "remediation": item.remediation,
            }))
            .collect::<Vec<_>>(),
        "unprobed": check.unprobed
            .iter()
            .map(|item| serde_json::json!({
                "capability": item.capability,
                "reason": item.reason,
                "reason_code": item.reason_code,
                "remediation": item.remediation,
            }))
            .collect::<Vec<_>>(),
    });
    error
}
