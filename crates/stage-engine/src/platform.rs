use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::evidence_v2::{BackendIdentity, OsFingerprint};
use stage_core::mode::{
    self, EnvironmentMetadata, HostFacts, ModeId, ModeMetadata, ModeObservation, ModePlan,
    RequirementCheck, RuleViolation,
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

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct InputRequest {
    pub operation: String,
    pub action: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct InputDelivery {
    pub operation: String,
    pub action: serde_json::Value,
    pub mechanism: String,
    pub observation_source: String,
    pub events: u64,
}

pub fn input_capability_for_operation(operation: &str) -> stage_core::mode::CapabilityId {
    match operation {
        "input.click" | "input.move" | "input.drag" => stage_core::mode::CapabilityId::PointerInput,
        "input.type" => stage_core::mode::CapabilityId::InputUnicode,
        "input.key" | "input.combo" => stage_core::mode::CapabilityId::KeyboardInput,
        _ => stage_core::mode::CapabilityId::PointerInput,
    }
}

pub fn unsupported_input_error(request: &InputRequest) -> StageError {
    let capability = input_capability_for_operation(&request.operation);
    let mut error = StageError::new(
        ErrorCode::CapabilityModeUnavailable,
        Phase::Preflight,
        format!(
            "platform backend does not support input operation '{}'",
            request.operation
        ),
    );
    error.details = serde_json::json!({
        "operation": request.operation,
        "capability": capability.as_str(),
        "reason": "backend_input_unsupported",
        "remediation": "use a backend that implements input delivery and verify capability_results before retrying",
    });
    error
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
    fn monotonic_ms(&self) -> u64 {
        self.now_unix_ms()
    }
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

    #[expect(
        clippy::disallowed_methods,
        reason = "wall-clock implementation of Clock::sleep_ms"
    )]
    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }

    fn monotonic_ms(&self) -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64
    }
}

pub trait ProcessProbe: Send + Sync {
    fn alive(&self, pid: u32) -> Result<bool, StageError>;
    fn start_identity(&self, _pid: u32) -> Option<String> {
        None
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProcessProbe;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub pgid: u32,
    pub state: char,
}

impl ProcessEntry {
    pub fn is_live(&self) -> bool {
        self.state != 'Z' && self.state != 'X' && self.state != 'z' && self.state != 'x'
    }
}

pub trait ProcessTable: Send + Sync {
    fn snapshot(&self) -> Option<Vec<ProcessEntry>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProcessTable;

pub fn parse_proc_stat_entry(pid: u32, stat: &str) -> Option<ProcessEntry> {
    let (_, rest) = stat.rsplit_once(')')?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let _ppid = fields.next()?;
    let pgid = fields.next()?.parse::<u32>().ok()?;
    Some(ProcessEntry { pid, pgid, state })
}

pub fn parse_ps_table(output: &str) -> Vec<ProcessEntry> {
    let mut entries = Vec::new();
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let Some(pid) = fields.next().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        let Some(pgid) = fields.next().and_then(|value| value.parse::<u32>().ok()) else {
            continue;
        };
        let Some(state) = fields.next().and_then(|value| value.chars().next()) else {
            continue;
        };
        entries.push(ProcessEntry { pid, pgid, state });
    }
    entries
}

impl ProcessTable for SystemProcessTable {
    fn snapshot(&self) -> Option<Vec<ProcessEntry>> {
        #[cfg(target_os = "linux")]
        {
            let entries = std::fs::read_dir("/proc").ok()?;
            let mut processes = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if !name.chars().all(|ch| ch.is_ascii_digit()) {
                    continue;
                }
                let Ok(pid) = name.parse::<u32>() else {
                    continue;
                };
                match std::fs::read_to_string(entry.path().join("stat")) {
                    Ok(stat) => {
                        let parsed = parse_proc_stat_entry(pid, &stat)?;
                        processes.push(parsed);
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::NotFound
                            && !entry.path().exists() =>
                    {
                        // The process exited between read_dir and reading its stat.
                        continue;
                    }
                    Err(_) => return None,
                }
            }
            Some(processes)
        }
        #[cfg(target_os = "macos")]
        {
            let output = std::process::Command::new("ps")
                .args(["-axo", "pid=,pgid=,stat="])
                .output()
                .ok()?;
            if !output.status.success() {
                return None;
            }
            Some(parse_ps_table(&String::from_utf8_lossy(&output.stdout)))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            None
        }
    }
}

pub fn process_is_live(table: &dyn ProcessTable, pid: u32) -> Option<bool> {
    table.snapshot().map(|entries| {
        entries
            .iter()
            .any(|entry| entry.pid == pid && entry.is_live())
    })
}

pub fn group_has_live(table: &dyn ProcessTable, pgid: u32) -> Option<bool> {
    table.snapshot().map(|entries| {
        entries
            .iter()
            .any(|entry| entry.pgid == pgid && entry.is_live())
    })
}

fn probe_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Execute, message)
}

/// Map a `kill(pid, 0)` error to liveness. `ESRCH` is definitely dead; `EPERM` is alive under
/// another uid (common on macOS); every other errno is unknown and must stay an error.
pub(crate) fn map_kill_errno(error: Errno, target: i32) -> Result<bool, StageError> {
    match error {
        Errno::ESRCH => Ok(false),
        Errno::EPERM => Ok(true),
        other => Err(probe_error(format!("probe process {target}: {other}"))),
    }
}

impl ProcessProbe for SystemProcessProbe {
    fn alive(&self, pid: u32) -> Result<bool, StageError> {
        if pid == 0 {
            return Err(probe_error(format!(
                "refusing to probe non-positive pid {pid}"
            )));
        }
        let raw = i32::try_from(pid)
            .map_err(|_| probe_error(format!("probe pid {pid} exceeds the platform range")))?;
        match kill(Pid::from_raw(raw), None) {
            Ok(()) => match process_is_live(&SystemProcessTable, pid) {
                Some(false) => Ok(false),
                _ => Ok(true),
            },
            Err(error) => map_kill_errno(error, raw),
        }
    }

    fn start_identity(&self, pid: u32) -> Option<String> {
        // One definition for every start-identity reader: `stage_platform::process`.
        stage_platform::process::ProcessIdentity::of(pid)
            .map(|identity| identity.as_str().to_owned())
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
    /// Re-attach to an existing viewer generation after a daemon restart. The default performs a
    /// single readiness probe; real viewers may use the grace window to wait for their socket.
    fn reattach(
        &self,
        ctx: &OpContext,
        viewer: &ViewerBinding,
        _grace_ms: u64,
    ) -> Result<bool, StageError> {
        self.verify_ready(ctx, viewer).map(|()| true)
    }
    fn capture(
        &self,
        ctx: &OpContext,
        viewer: &ViewerBinding,
        request: &CaptureRequest,
    ) -> Result<CapturedBytes, StageError>;
    fn input(
        &self,
        _ctx: &OpContext,
        _viewer: &ViewerBinding,
        request: &InputRequest,
    ) -> Result<InputDelivery, StageError> {
        Err(unsupported_input_error(request))
    }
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
    fn deliver_input(
        &self,
        _ctx: &OpContext,
        _viewer: &ViewerBinding,
        request: &InputRequest,
    ) -> Result<InputDelivery, StageError> {
        Err(unsupported_input_error(request))
    }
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
    /// Optional read-only host probes recorded with a lifecycle outcome (console/machine state).
    fn lifecycle_probes(&self, _ctx: &OpContext) -> Result<Option<serde_json::Value>, StageError> {
        Ok(None)
    }
}

pub trait PlatformInfo: Send + Sync {
    fn backend(&self) -> BackendIdentity;
    fn os_facts(&self) -> Observation<OsFingerprint>;
    fn host_key(&self) -> Observation<String>;
    fn host_facts(&self) -> HostFacts;
    /// Observation provenance policy chosen by this backend.
    fn observation_policy(&self) -> stage_core::observe::ObservationPolicy;
    /// Observed console/stage account identities used to build evidence redactors. Backends that
    /// have not observed a non-empty identity fail closed instead of returning an empty name.
    fn observed_identities(&self) -> Result<stage_core::redact::ObservedIdentities, StageError> {
        Err(StageError::new(
            ErrorCode::PolicyConsoleUserTarget,
            Phase::Preflight,
            "platform backend has no observed console/stage identities for redaction",
        ))
    }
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

    pub fn observation_policy(&self) -> stage_core::observe::ObservationPolicy {
        self.info.observation_policy()
    }
}

pub fn merge_requirements(
    profile_requires: &[stage_core::mode::CapabilityRequirement],
    tests: &[stage_core::stagefile::plan::PlanTest],
    selected: &[String],
) -> mode::RequirementSet {
    let mut requirements = mode::RequirementSet::default();
    requirements.extend_requirements(profile_requires.iter().cloned());
    for test in tests {
        if selected.is_empty() || selected.iter().any(|name| name == &test.name) {
            requirements.extend_requirements(test.requires.iter().cloned());
        }
    }
    requirements
}

pub fn missing_capabilities_error(mode: ModeId, check: &RequirementCheck) -> StageError {
    let all: Vec<&mode::MissingCapability> =
        check.missing.iter().chain(check.unprobed.iter()).collect();
    let code = if all
        .iter()
        .any(|item| item.reason_code == ErrorCode::HarnessInvariantViolation)
    {
        ErrorCode::HarnessInvariantViolation
    } else if check.missing.is_empty() && !check.unprobed.is_empty() {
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
                "required_fidelity": item.required_fidelity,
                "observed_fidelity": item.observed_fidelity,
                "mechanism": item.mechanism,
                "observation_source": item.observation_source,
                "reason": item.reason,
                "reason_code": item.reason_code,
                "remediation": item.remediation,
            }))
            .collect::<Vec<_>>(),
        "unprobed": check.unprobed
            .iter()
            .map(|item| serde_json::json!({
                "capability": item.capability,
                "required_fidelity": item.required_fidelity,
                "observed_fidelity": item.observed_fidelity,
                "mechanism": item.mechanism,
                "observation_source": item.observation_source,
                "reason": item.reason,
                "reason_code": item.reason_code,
                "remediation": item.remediation,
            }))
            .collect::<Vec<_>>(),
    });
    error
}

#[cfg(test)]
mod tests {
    use super::map_kill_errno;
    use nix::errno::Errno;
    use stage_core::error::ErrorCode;

    #[test]
    fn kill_error_mapping_eperm_live_esrch_dead_other_error() {
        assert!(map_kill_errno(Errno::EPERM, 4242).unwrap());
        assert!(!map_kill_errno(Errno::ESRCH, 4242).unwrap());
        let invalid = map_kill_errno(Errno::EINVAL, 4242).unwrap_err();
        assert_eq!(invalid.code, ErrorCode::HostIoError);
        let other = map_kill_errno(Errno::EIO, 4242).unwrap_err();
        assert_eq!(other.code, ErrorCode::HostIoError);
    }
}
