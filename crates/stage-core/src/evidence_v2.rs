//! Evidence v2 schema, atomic staged writer, integrity sealing and staging recovery.

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::durable::{self, DurableWriteClass};
use crate::error::{
    CleanupReport, CleanupStep, ErrorCode, PartialState, Phase, RunContext, StageError,
};
use crate::mode::{
    self, BuiltinModeContract, CapabilityId, CapabilityRequirement, EnvironmentMetadata, HostFacts,
    ModeContract, ModeId, ModeMetadata, SipPosture,
};
use crate::observe::Observation;

pub const EVIDENCE_SCHEMA_VERSION: u32 = 2;
pub const EVIDENCE_KIND_RUN: &str = "run";
pub const EVIDENCE_KIND_VERDICT: &str = "run_verdict";
pub const EVIDENCE_KIND_PROVENANCE: &str = "provenance";
pub const EVIDENCE_KIND_FINGERPRINT: &str = "fingerprint";
pub const EVIDENCE_KIND_CLEANUP: &str = "cleanup";
pub const EVIDENCE_KIND_CAPTURE: &str = "capture";
pub const EVIDENCE_KIND_ARTIFACTS: &str = "artifacts";
pub const EVIDENCE_KIND_INTEGRITY: &str = "integrity";
pub const EVIDENCE_KIND_MEASUREMENTS: &str = "measurements";
pub const EVIDENCE_KIND_IMPORT: &str = "import";

pub const STALE_STAGING_GRACE_SECS: u64 = 24 * 60 * 60;

#[cfg(feature = "test-hooks")]
static LIGHT_READS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Number of lightweight metadata files read by `list_bundles` since the last reset.
#[cfg(feature = "test-hooks")]
pub fn lightweight_read_count() -> u64 {
    LIGHT_READS.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(feature = "test-hooks")]
pub fn reset_lightweight_read_count() {
    LIGHT_READS.store(0, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(feature = "test-hooks")]
fn record_lightweight_read() {
    LIGHT_READS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

fn evidence_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Report, message)
}

fn write_error(message: impl Into<String>) -> StageError {
    evidence_error(ErrorCode::HostEvidenceWriteFailed, message)
}

fn integrity_error(message: impl Into<String>) -> StageError {
    evidence_error(ErrorCode::HarnessEvidenceIntegrityFailed, message)
}

fn schema_error(message: impl Into<String>) -> StageError {
    evidence_error(ErrorCode::HarnessEvidenceSchemaInvalid, message)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn stream_file_sha256(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total = total.saturating_add(read as u64);
    }
    let digest = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok((total, digest))
}

pub fn format_timestamp(unix: u64) -> String {
    DateTime::<chrono::Utc>::from_timestamp(i64::try_from(unix).unwrap_or(i64::MAX), 0)
        .map(|value| value.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| String::from("1970-01-01T00:00:00Z"))
}

pub fn parse_timestamp(text: &str) -> Option<u64> {
    DateTime::parse_from_rfc3339(text)
        .ok()
        .and_then(|value| u64::try_from(value.timestamp()).ok())
}

fn compact_utc(unix: u64) -> String {
    DateTime::<chrono::Utc>::from_timestamp(i64::try_from(unix).unwrap_or(i64::MAX), 0)
        .map(|value| value.format("%Y%m%dT%H%M%SZ").to_string())
        .unwrap_or_else(|| String::from("19700101T000000Z"))
}

pub fn format_run_id(unix: u64, seed: &str) -> String {
    let suffix = if seed.len() == 8
        && seed
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    {
        seed.to_owned()
    } else {
        sha256_hex(seed.as_bytes())[..8].to_owned()
    };
    format!("run-{}-{suffix}", compact_utc(unix))
}

pub fn new_run_id(unix: u64, seed: &str) -> String {
    format_run_id(unix, seed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunResult {
    Pass,
    Fail,
    Error,
    NotRun,
    Timeout,
    Cancelled,
    Incomplete,
}

impl RunResult {
    pub fn as_str(self) -> &'static str {
        match self {
            RunResult::Pass => "pass",
            RunResult::Fail => "fail",
            RunResult::Error => "error",
            RunResult::NotRun => "not_run",
            RunResult::Timeout => "timeout",
            RunResult::Cancelled => "cancelled",
            RunResult::Incomplete => "incomplete",
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            RunResult::Pass => 0,
            RunResult::Fail => 1,
            RunResult::Error => 5,
            RunResult::NotRun => 2,
            RunResult::Timeout => 98,
            RunResult::Cancelled => 9,
            RunResult::Incomplete => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Open,
    NotRun,
    Running,
    Finalizing,
    Completed,
    Error,
    Incomplete,
}

impl RunState {
    pub fn as_str(self) -> &'static str {
        match self {
            RunState::Open => "open",
            RunState::NotRun => "not_run",
            RunState::Running => "running",
            RunState::Finalizing => "finalizing",
            RunState::Completed => "completed",
            RunState::Error => "error",
            RunState::Incomplete => "incomplete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestStatus {
    Pass,
    Fail,
    Error,
    Timeout,
    Skipped,
    NotRun,
    Interrupted,
}

impl TestStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            TestStatus::Pass => "pass",
            TestStatus::Fail => "fail",
            TestStatus::Error => "error",
            TestStatus::Timeout => "timeout",
            TestStatus::Skipped => "skipped",
            TestStatus::NotRun => "not_run",
            TestStatus::Interrupted => "interrupted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RunSummary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub errored: usize,
    pub timed_out: usize,
    pub skipped: usize,
    pub not_run: usize,
    pub interrupted: usize,
}

impl RunSummary {
    pub fn from_tests(tests: &[TestResult]) -> Self {
        let mut summary = Self {
            total: tests.len(),
            ..Self::default()
        };
        for test in tests {
            match test.status {
                TestStatus::Pass => summary.passed += 1,
                TestStatus::Fail => summary.failed += 1,
                TestStatus::Error => summary.errored += 1,
                TestStatus::Timeout => summary.timed_out += 1,
                TestStatus::Skipped => summary.skipped += 1,
                TestStatus::NotRun => summary.not_run += 1,
                TestStatus::Interrupted => summary.interrupted += 1,
            }
        }
        summary
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityResult {
    pub id: CapabilityId,
    #[serde(flatten)]
    pub result: mode::CapabilityResult,
}

impl CapabilityResult {
    pub fn from_mode_result(id: CapabilityId, result: &mode::CapabilityResult) -> Self {
        Self {
            id,
            result: result.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRecord {
    pub attempt: u32,
    pub status: TestStatus,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub signal: Option<i32>,
    pub duration_ms: u64,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub artifact_ids: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub log_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestResult {
    pub test_id: String,
    pub name: String,
    pub adapter: String,
    pub status: TestStatus,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub signal: Option<i32>,
    pub started_at: String,
    pub ended_at: String,
    pub duration_ms: u64,
    #[serde(default)]
    pub requirements: Vec<CapabilityRequirement>,
    #[serde(default)]
    pub capability_results: Vec<CapabilityResult>,
    #[serde(default)]
    pub attempts: Vec<AttemptRecord>,
    #[serde(default)]
    pub flake: bool,
    #[serde(default)]
    pub passed_after_retry: bool,
    #[serde(default)]
    pub measurement_ids: Vec<String>,
    #[serde(default)]
    pub artifact_ids: Vec<String>,
    #[serde(default)]
    pub log_refs: Vec<String>,
    #[serde(default)]
    pub skipped_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRecord {
    pub id: String,
    pub status: String,
    pub passed: bool,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selection {
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub tests: Vec<String>,
    #[serde(default)]
    pub plan_hash: Option<String>,
    #[serde(default)]
    pub lockfile_sha256: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
}

impl Default for Selection {
    fn default() -> Self {
        Self {
            all: true,
            tests: Vec::new(),
            plan_hash: None,
            lockfile_sha256: None,
            profile: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunFiles {
    pub verdict: String,
    pub provenance: String,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurements: Option<String>,
    pub events: String,
    pub artifacts: String,
    pub capture: String,
    pub cleanup: String,
    pub integrity: String,
}

impl RunFiles {
    pub fn canonical() -> Self {
        Self {
            verdict: String::from("verdict.json"),
            provenance: String::from("provenance.json"),
            fingerprint: String::from("fingerprint.json"),
            measurements: None,
            events: String::from("events.ndjson"),
            artifacts: String::from("artifacts/manifest.json"),
            capture: String::from("capture.json"),
            cleanup: String::from("cleanup.json"),
            integrity: String::from("integrity.json"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRecord {
    pub reason: String,
    pub recovered_at: String,
    pub last_known_phase: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecord {
    pub schema_version: u32,
    pub kind: String,
    pub run_id: String,
    pub name: String,
    pub state: RunState,
    pub mode: ModeId,
    pub stage: String,
    pub created_at: String,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub ended_at: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub parent_run_id: Option<String>,
    pub attempt: u32,
    #[serde(default)]
    pub attempt_of: Option<String>,
    pub selection: Selection,
    pub files: RunFiles,
    #[serde(default)]
    pub recovery: Option<RecoveryRecord>,
}

impl RunRecord {
    pub fn new(
        run_id: impl Into<String>,
        stage: impl Into<String>,
        name: impl Into<String>,
        mode: ModeId,
        created_at_unix: u64,
        selection: Selection,
    ) -> Self {
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            kind: String::from(EVIDENCE_KIND_RUN),
            run_id: run_id.into(),
            name: name.into(),
            state: RunState::Open,
            mode,
            stage: stage.into(),
            created_at: format_timestamp(created_at_unix),
            started_at: None,
            ended_at: None,
            duration_ms: None,
            correlation_id: None,
            request_id: None,
            parent_run_id: None,
            attempt: 1,
            attempt_of: None,
            selection,
            files: RunFiles::canonical(),
            recovery: None,
        }
    }

    pub fn with_state(mut self, state: RunState) -> Self {
        self.state = state;
        self
    }

    pub fn with_times(mut self, started_at_unix: Option<u64>, ended_at_unix: Option<u64>) -> Self {
        if let Some(started) = started_at_unix {
            self.started_at = Some(format_timestamp(started));
        }
        if let Some(ended) = ended_at_unix {
            self.ended_at = Some(format_timestamp(ended));
        }
        if let (Some(start), Some(end)) = (started_at_unix, ended_at_unix) {
            self.duration_ms = Some(end.saturating_sub(start).saturating_mul(1000));
        }
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub schema_version: u32,
    pub kind: String,
    pub run_id: String,
    pub mode: ModeId,
    #[serde(default)]
    pub test: Option<String>,
    #[serde(default)]
    pub app: Option<Value>,
    pub result: RunResult,
    #[serde(default)]
    pub errors: Vec<StageError>,
    #[serde(default)]
    pub warnings: Vec<StageError>,
    pub summary: RunSummary,
    #[serde(default)]
    pub tests: Vec<TestResult>,
    #[serde(default)]
    pub checks: Vec<CheckRecord>,
    pub cleanup: CleanupReport,
    pub partial_state: PartialState,
    #[serde(default)]
    pub degraded: Vec<String>,
    pub mode_metadata: ModeMetadata,
    pub rc: i32,
    pub console_verdict: String,
    #[serde(default)]
    pub overall: Option<String>,
    #[serde(default)]
    pub recovery: Option<RecoveryRecord>,
}

impl Verdict {
    pub fn new(
        run: &RunRecord,
        result: RunResult,
        mode_metadata: ModeMetadata,
        cleanup: CleanupReport,
        partial_state: PartialState,
    ) -> Self {
        let console_verdict = if cleanup.effective_verified() {
            "clean"
        } else {
            "attention"
        };
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            kind: String::from(EVIDENCE_KIND_VERDICT),
            run_id: run.run_id.clone(),
            mode: run.mode,
            test: if run.selection.tests.len() == 1 {
                run.selection.tests.first().cloned()
            } else {
                None
            },
            app: None,
            result,
            errors: Vec::new(),
            warnings: Vec::new(),
            summary: RunSummary::default(),
            tests: Vec::new(),
            checks: Vec::new(),
            cleanup,
            partial_state,
            degraded: Vec::new(),
            mode_metadata,
            rc: result.exit_code(),
            console_verdict: String::from(console_verdict),
            overall: None,
            recovery: None,
        }
    }

    pub fn with_tests(mut self, tests: Vec<TestResult>) -> Self {
        self.summary = RunSummary::from_tests(&tests);
        self.tests = tests;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationProvenance {
    pub command: String,
    #[serde(default)]
    pub arg_hash: Option<String>,
    #[serde(default)]
    pub env_names: Vec<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

impl Default for InvocationProvenance {
    fn default() -> Self {
        Self {
            command: String::from("stage test"),
            arg_hash: None,
            env_names: Vec::new(),
            correlation_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub schema_version: u32,
    pub kind: String,
    pub run_id: String,
    pub stage_version: String,
    #[serde(default)]
    pub stage_source_commit: Option<String>,
    #[serde(default)]
    pub daemon_version: Option<String>,
    pub protocol_version: u32,
    pub manifest_sha256: String,
    #[serde(default)]
    pub plan_hash: Option<String>,
    #[serde(default)]
    pub lockfile_version: Option<u32>,
    #[serde(default)]
    pub lockfile_sha256: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub test_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub backend: BackendIdentity,
    #[serde(default)]
    pub sip: Observation<SipPosture>,
    pub invocation: InvocationProvenance,
}

impl Provenance {
    pub fn new(
        run_id: impl Into<String>,
        stage_version: impl Into<String>,
        manifest_sha256: impl Into<String>,
        plan_hash: Option<String>,
        profile: Option<String>,
    ) -> Self {
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            kind: String::from(EVIDENCE_KIND_PROVENANCE),
            run_id: run_id.into(),
            stage_version: stage_version.into(),
            stage_source_commit: None,
            daemon_version: None,
            protocol_version: 2,
            manifest_sha256: manifest_sha256.into(),
            plan_hash,
            lockfile_version: None,
            lockfile_sha256: None,
            profile,
            test_hashes: BTreeMap::new(),
            backend: BackendIdentity::unknown(),
            sip: Observation::unprobed(),
            invocation: InvocationProvenance::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BackendIdentity {
    pub kind: String,
    #[serde(default)]
    pub version: Option<String>,
}

impl BackendIdentity {
    pub fn unknown() -> Self {
        Self {
            kind: String::from("unknown"),
            version: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OsFingerprint {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub build: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintExtensions {
    #[serde(default)]
    pub backend: BackendIdentity,
    #[serde(default)]
    pub os: Observation<OsFingerprint>,
    pub display_identity: Value,
    #[serde(default)]
    pub host_key: Observation<String>,
    #[serde(default)]
    pub sip: Observation<SipPosture>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceFingerprint {
    pub schema_version: u32,
    pub kind: String,
    pub mode_contract_version: u32,
    pub mode_metadata: ModeMetadata,
    pub extensions: FingerprintExtensions,
}

impl EvidenceFingerprint {
    pub fn new(mode_metadata: ModeMetadata, extensions: FingerprintExtensions) -> Self {
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            kind: String::from(EVIDENCE_KIND_FINGERPRINT),
            mode_contract_version: mode::MODE_CONTRACT_VERSION,
            mode_metadata,
            extensions,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanupRecord {
    pub schema_version: u32,
    pub kind: String,
    pub run_id: String,
    #[serde(flatten)]
    pub report: CleanupReport,
}

impl CleanupRecord {
    pub fn new(run_id: impl Into<String>, report: CleanupReport) -> Self {
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            kind: String::from(EVIDENCE_KIND_CLEANUP),
            run_id: run_id.into(),
            report,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureStatus {
    Captured,
    Skipped,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureDecision {
    pub selector: String,
    #[serde(default)]
    pub test_id: Option<String>,
    #[serde(default)]
    pub attempt: Option<u32>,
    pub status: CaptureStatus,
    #[serde(default)]
    pub artifact_id: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRecord {
    pub schema_version: u32,
    pub kind: String,
    pub run_id: String,
    #[serde(default)]
    pub decisions: Vec<CaptureDecision>,
}

impl CaptureRecord {
    pub fn new(run_id: impl Into<String>, decisions: Vec<CaptureDecision>) -> Self {
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            kind: String::from(EVIDENCE_KIND_CAPTURE),
            run_id: run_id.into(),
            decisions,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactPrivacy {
    Public,
    LocalRestricted,
    SensitiveVisual,
}

impl ArtifactPrivacy {
    pub fn as_str(self) -> &'static str {
        match self {
            ArtifactPrivacy::Public => "public",
            ArtifactPrivacy::LocalRestricted => "local-restricted",
            ArtifactPrivacy::SensitiveVisual => "sensitive-visual",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub artifact_id: String,
    #[serde(default)]
    pub test_id: Option<String>,
    #[serde(default)]
    pub attempt: Option<u32>,
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub source_path: Option<String>,
    pub path: String,
    pub media_type: String,
    pub bytes: u64,
    pub sha256: String,
    pub privacy_class: ArtifactPrivacy,
    pub redaction: String,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArtifactWriteOptions {
    pub redacted: bool,
    pub lossy: bool,
    pub truncated: bool,
}

impl ArtifactWriteOptions {
    fn redaction_label(&self) -> String {
        if self.redacted && self.lossy {
            String::from("lossy-redacted")
        } else if self.redacted {
            String::from("redacted")
        } else {
            String::from("none")
        }
    }
}

pub const DEFAULT_SINGLE_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_BUNDLE_ARTIFACT_BYTES: usize = 256 * 1024 * 1024;
pub const DEFAULT_MAX_ARTIFACTS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactLimits {
    pub single_bytes: usize,
    pub bundle_bytes: usize,
    pub max_artifacts: usize,
}

impl Default for ArtifactLimits {
    fn default() -> Self {
        Self {
            single_bytes: DEFAULT_SINGLE_ARTIFACT_BYTES,
            bundle_bytes: DEFAULT_BUNDLE_ARTIFACT_BYTES,
            max_artifacts: DEFAULT_MAX_ARTIFACTS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactBudgetOverflow {
    pub path: String,
    pub reason: String,
    pub original_bytes: u64,
    pub stored_bytes: u64,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactManifest {
    pub schema_version: u32,
    pub kind: String,
    pub run_id: String,
    #[serde(default)]
    pub artifacts: Vec<ArtifactRecord>,
}

impl ArtifactManifest {
    pub fn new(run_id: impl Into<String>, artifacts: Vec<ArtifactRecord>) -> Self {
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            kind: String::from(EVIDENCE_KIND_ARTIFACTS),
            run_id: run_id.into(),
            artifacts,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategoryV2 {
    Lease,
    Stage,
    Run,
    Approval,
    Evidence,
    Mode,
    Shadow,
    Helper,
    System,
}

impl EventCategoryV2 {
    pub const ALL: [EventCategoryV2; 9] = [
        EventCategoryV2::Lease,
        EventCategoryV2::Stage,
        EventCategoryV2::Run,
        EventCategoryV2::Approval,
        EventCategoryV2::Evidence,
        EventCategoryV2::Mode,
        EventCategoryV2::Shadow,
        EventCategoryV2::Helper,
        EventCategoryV2::System,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            EventCategoryV2::Lease => "lease",
            EventCategoryV2::Stage => "stage",
            EventCategoryV2::Run => "run",
            EventCategoryV2::Approval => "approval",
            EventCategoryV2::Evidence => "evidence",
            EventCategoryV2::Mode => "mode",
            EventCategoryV2::Shadow => "shadow",
            EventCategoryV2::Helper => "helper",
            EventCategoryV2::System => "system",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|item| item.as_str() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunEvent {
    pub schema_version: u32,
    pub run_seq: u64,
    pub ts_unix: u64,
    pub ts: String,
    pub event_id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub category: EventCategoryV2,
    pub stage: String,
    pub mode: ModeId,
    pub run_id: String,
    #[serde(default)]
    pub test: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    pub ok: bool,
    pub severity: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub error_class: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    pub message: String,
    #[serde(default)]
    pub data: Value,
}

impl RunEvent {
    pub fn new(
        run_id: impl Into<String>,
        stage: impl Into<String>,
        mode: ModeId,
        ts_unix: u64,
        event_type: impl Into<String>,
        category: EventCategoryV2,
        message: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            run_seq: 0,
            ts_unix,
            ts: format_timestamp(ts_unix),
            event_id: String::new(),
            event_type: event_type.into(),
            category,
            stage: stage.into(),
            mode,
            run_id: run_id.into(),
            test: None,
            action: None,
            ok: true,
            severity: String::from("info"),
            code: None,
            error_class: None,
            correlation_id: None,
            message: message.into(),
            data: Value::Null,
        }
    }

    pub fn with_test(mut self, test: impl Into<String>) -> Self {
        self.test = Some(test.into());
        self
    }

    pub fn with_ok(mut self, ok: bool) -> Self {
        self.ok = ok;
        self
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = data;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeasurementWindow {
    pub started_at: String,
    pub ended_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct MeasurementScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_scope: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeasurementRecord {
    pub measurement_id: String,
    pub name: String,
    pub value: Option<f64>,
    pub unit: String,
    pub aggregation: String,
    pub quality: String,
    pub probe: String,
    pub probe_version: u32,
    pub method: String,
    pub sample_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling_interval_ms: Option<u64>,
    pub window: MeasurementWindow,
    pub scope: MeasurementScope,
    pub source: String,
    pub clock: String,
    pub uncertainty: Value,
    #[serde(default)]
    pub metadata: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_measured_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeasurementsDocument {
    pub schema_version: u32,
    pub kind: String,
    pub run_id: String,
    #[serde(default)]
    pub measurements: Vec<MeasurementRecord>,
}

impl MeasurementsDocument {
    pub fn new(run_id: impl Into<String>, measurements: Vec<MeasurementRecord>) -> Self {
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            kind: String::from(EVIDENCE_KIND_MEASUREMENTS),
            run_id: run_id.into(),
            measurements,
        }
    }

    pub fn validate(&self, run_id: &str) -> Result<(), StageError> {
        check_schema_version(self.schema_version, EVIDENCE_KIND_MEASUREMENTS)?;
        if self.kind != EVIDENCE_KIND_MEASUREMENTS || self.run_id != run_id {
            return Err(schema_error(
                "measurements document has an invalid kind or run_id",
            ));
        }
        let mut ids = std::collections::BTreeSet::new();
        for item in &self.measurements {
            if item.measurement_id.trim().is_empty() || !ids.insert(item.measurement_id.as_str()) {
                return Err(schema_error(
                    "measurements document has an empty or duplicate measurement_id",
                ));
            }
            let quality_ok = matches!(
                item.quality.as_str(),
                "measured" | "estimated" | "not_measured"
            );
            if !quality_ok {
                return Err(schema_error(format!(
                    "measurement '{}' has unsupported quality '{}'",
                    item.measurement_id, item.quality
                )));
            }
            if item.quality == "not_measured" {
                if item.value.is_some()
                    || item
                        .not_measured_reason
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                {
                    return Err(schema_error(format!(
                        "not_measured measurement '{}' must have null value and a reason",
                        item.measurement_id
                    )));
                }
            } else if item.value.is_none() {
                return Err(schema_error(format!(
                    "{} measurement '{}' must have a numeric value",
                    item.quality, item.measurement_id
                )));
            }
            if item.unit.trim().is_empty() {
                return Err(schema_error(format!(
                    "measurement '{}' must declare an explicit unit",
                    item.measurement_id
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRecord {
    pub schema_version: u32,
    pub kind: String,
    pub run_id: String,
    pub export_id: String,
    pub original_run_id: String,
    #[serde(rename = "trust")]
    pub provenance: String,
    pub imported_at: String,
    pub rules_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityEntry {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityManifest {
    pub schema_version: u32,
    pub kind: String,
    pub algorithm: String,
    #[serde(default)]
    pub signature: Option<Value>,
    pub files: Vec<IntegrityEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBundle {
    pub run_id: String,
    pub mode: ModeId,
    pub path: PathBuf,
    pub integrity: IntegrityManifest,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifiedBundle {
    pub run_id: String,
    pub mode: ModeId,
    pub result: RunResult,
    pub verdict: Verdict,
    pub run: RunRecord,
    #[serde(default)]
    pub artifacts: Option<ArtifactManifest>,
    #[serde(default)]
    pub measurements: Option<MeasurementsDocument>,
    #[serde(default)]
    pub import: Option<ImportRecord>,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSummary {
    pub run_id: String,
    pub mode: ModeId,
    pub result: Option<RunResult>,
    pub verified: bool,
    pub path: PathBuf,
    #[serde(default = "default_schema_label")]
    pub schema: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default, rename = "trust")]
    pub provenance: String,
    #[serde(default)]
    pub summary: Option<RunSummary>,
    /// `not_checked` for lightweight list summaries, `verified` after a full verify.
    #[serde(default = "default_integrity_label")]
    pub integrity: String,
    /// Present when a lightweight bundle summary could not be read/validated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn default_integrity_label() -> String {
    String::from("not_checked")
}

fn default_schema_label() -> String {
    String::from("v2")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredStaging {
    pub run_id: String,
    pub mode: ModeId,
    pub path: PathBuf,
}

fn temp_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}", std::process::id())
}

fn safe_relative(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return false;
    }
    let candidate = Path::new(path);
    let mut components = 0usize;
    for component in candidate.components() {
        match component {
            Component::Normal(_) => components += 1,
            _ => return false,
        }
    }
    components > 0 && !path.ends_with('/')
}

/// Canonical staging directory for a run. Callers must prepare this directory with a private
/// directory primitive before creating a bundle writer.
pub fn staging_path(evidence_root: &Path, run_id: &str) -> PathBuf {
    evidence_root.join("staging").join(run_id)
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StageError> {
    let boundary = format!(
        "evidence.write_atomic.{}",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| String::from("unknown"))
    );
    durable::tag(
        &boundary,
        DurableWriteClass::Authoritative,
        write_atomic_inner(path, bytes, &boundary),
    )
}

fn write_atomic_inner(path: &Path, bytes: &[u8], boundary: &str) -> Result<(), StageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("file"));
    let tmp = parent.join(format!(".{file_name}.tmp-{}", temp_suffix()));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|error| write_error(format!("create temp file: {error}")))?;
        file.write_all(bytes)
            .map_err(|error| write_error(format!("write temp file: {error}")))?;
        file.sync_all()
            .map_err(|error| write_error(format!("sync temp file: {error}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| write_error(format!("change temp file permissions: {error}")))?;
        }
    }
    if let Err(error) = fs::rename(&tmp, path) {
        if let Err(cleanup_error) = fs::remove_file(&tmp) {
            if cleanup_error.kind() != std::io::ErrorKind::NotFound {
                return Err(write_error(format!(
                    "replace file atomically: {error}; clean temp: {cleanup_error}"
                )));
            }
        }
        return Err(write_error(format!("replace file atomically: {error}")));
    }
    fsync_dir(parent)?;
    durable::observe(boundary, DurableWriteClass::Authoritative)
        .map_err(|error| write_error(format!("publish evidence file: {error}")))?;
    Ok(())
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), StageError> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| write_error(format!("serialize evidence json: {error}")))?;
    text.push('\n');
    write_atomic(path, text.as_bytes())
}

fn fsync_dir(path: &Path) -> Result<(), StageError> {
    #[cfg(unix)]
    {
        let file = fs::File::open(path)
            .map_err(|error| write_error(format!("open directory for sync: {error}")))?;
        file.sync_all()
            .map_err(|error| write_error(format!("sync directory: {error}")))?;
    }
    #[cfg(not(unix))]
    {
        let _path = path;
    }
    Ok(())
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        String::from("artifact.bin")
    } else {
        trimmed.chars().take(120).collect()
    }
}

pub struct BundleWriter {
    evidence_root: PathBuf,
    staging_dir: PathBuf,
    run_id: String,
    mode: ModeId,
    next_event_seq: Cell<u64>,
    next_artifact_seq: Cell<u64>,
    artifacts: RefCell<Vec<ArtifactRecord>>,
    captures: RefCell<Vec<CaptureDecision>>,
    limits: Cell<ArtifactLimits>,
    used_bytes: Cell<usize>,
    used_count: Cell<usize>,
    budget_overflows: RefCell<Vec<ArtifactBudgetOverflow>>,
    measurements: RefCell<Option<MeasurementsDocument>>,
    redactor: crate::redact::Redactor,
}

impl BundleWriter {
    pub fn create(
        evidence_root: &Path,
        run_id: &str,
        mode: ModeId,
        run: &RunRecord,
        redactor: &crate::redact::Redactor,
    ) -> Result<Self, StageError> {
        if run_id.is_empty() || !safe_relative(run_id) || run_id.contains('/') {
            return Err(write_error("invalid run_id for staging directory"));
        }
        let staging_dir = staging_path(evidence_root, run_id);
        if !staging_dir.is_dir() {
            return Err(write_error(format!(
                "staging directory was not prepared for {run_id}"
            )));
        }
        let writer = Self {
            evidence_root: evidence_root.to_path_buf(),
            staging_dir,
            run_id: run_id.to_owned(),
            mode,
            next_event_seq: Cell::new(0),
            next_artifact_seq: Cell::new(0),
            artifacts: RefCell::new(Vec::new()),
            captures: RefCell::new(Vec::new()),
            limits: Cell::new(ArtifactLimits::default()),
            used_bytes: Cell::new(0),
            used_count: Cell::new(0),
            budget_overflows: RefCell::new(Vec::new()),
            measurements: RefCell::new(None),
            redactor: redactor.clone(),
        };
        write_atomic(
            &writer.staging_dir.join(".mode"),
            format!("{mode}\n").as_bytes(),
        )?;
        write_atomic(&writer.staging_dir.join("events.ndjson"), b"")?;
        writer.write_run(run)?;
        Ok(writer)
    }

    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn mode(&self) -> ModeId {
        self.mode
    }

    fn redacted_run(&self, run: &RunRecord) -> RunRecord {
        let mut redacted = run.clone();
        redacted.correlation_id = redacted
            .correlation_id
            .as_deref()
            .map(|value| self.redactor.scrub_str(value));
        redacted.request_id = redacted
            .request_id
            .as_deref()
            .map(|value| self.redactor.scrub_str(value));
        redacted.parent_run_id = redacted
            .parent_run_id
            .as_deref()
            .map(|value| self.redactor.scrub_str(value));
        redacted
    }

    fn redacted_provenance(&self, value: &Provenance) -> Provenance {
        let mut redacted = value.clone();
        redacted.invocation.correlation_id = redacted
            .invocation
            .correlation_id
            .as_deref()
            .map(|correlation| self.redactor.scrub_str(correlation));
        redacted
    }

    pub fn write_run(&self, run: &RunRecord) -> Result<(), StageError> {
        if run.run_id != self.run_id || run.mode != self.mode {
            return Err(evidence_error(
                ErrorCode::HarnessInvariantViolation,
                "run record identity does not match evidence writer",
            ));
        }
        let redacted = self.redacted_run(run);
        write_json_atomic(&self.staging_dir.join("run.json"), &redacted)
    }

    pub fn write_provenance(&self, value: &Provenance) -> Result<(), StageError> {
        if value.run_id != self.run_id {
            return Err(evidence_error(
                ErrorCode::HarnessInvariantViolation,
                "provenance run_id does not match evidence writer",
            ));
        }
        let redacted = self.redacted_provenance(value);
        write_json_atomic(&self.staging_dir.join("provenance.json"), &redacted)
    }

    pub fn write_fingerprint(&self, value: &EvidenceFingerprint) -> Result<(), StageError> {
        if value.mode_metadata.run_id != self.run_id {
            return Err(evidence_error(
                ErrorCode::HarnessInvariantViolation,
                "fingerprint run_id does not match evidence writer",
            ));
        }
        write_json_atomic(&self.staging_dir.join("fingerprint.json"), value)
    }

    pub fn write_text(&self, relative: &str, text: &str) -> Result<(), StageError> {
        let scrubbed = self.redactor.scrub_str(text);
        self.write_bytes(relative, scrubbed.as_bytes())
    }

    pub fn write_bytes(&self, relative: &str, bytes: &[u8]) -> Result<(), StageError> {
        self.write_budgeted(relative, bytes)?;
        Ok(())
    }

    pub fn set_artifact_limits(&self, limits: ArtifactLimits) {
        self.limits.set(limits);
    }

    pub fn with_artifact_limits(self, limits: ArtifactLimits) -> Self {
        self.set_artifact_limits(limits);
        self
    }

    pub fn take_budget_overflows(&self) -> Vec<ArtifactBudgetOverflow> {
        self.budget_overflows
            .try_borrow_mut()
            .map(|mut items| std::mem::take(&mut *items))
            .unwrap_or_default()
    }

    pub fn set_measurements(&self, measurements: Vec<MeasurementRecord>) -> Result<(), StageError> {
        let doc = MeasurementsDocument::new(&self.run_id, measurements);
        doc.validate(&self.run_id)?;
        *self
            .measurements
            .try_borrow_mut()
            .map_err(|_| write_error("measurement store is busy"))? = Some(doc);
        Ok(())
    }

    fn record_overflow(
        &self,
        path: &str,
        reason: &str,
        original_bytes: usize,
        stored_bytes: usize,
        limit: usize,
    ) {
        if let Ok(mut overflows) = self.budget_overflows.try_borrow_mut() {
            overflows.push(ArtifactBudgetOverflow {
                path: path.to_owned(),
                reason: reason.to_owned(),
                original_bytes: u64::try_from(original_bytes).unwrap_or(u64::MAX),
                stored_bytes: u64::try_from(stored_bytes).unwrap_or(u64::MAX),
                limit,
            });
        }
    }

    fn write_budgeted(
        &self,
        relative: &str,
        bytes: &[u8],
    ) -> Result<(Vec<u8>, bool, bool), StageError> {
        if !safe_relative(relative) {
            return Err(write_error(format!(
                "invalid evidence-relative path '{relative}'"
            )));
        }
        if relative == "integrity.json" || relative == ".mode" || relative.starts_with(".tmp") {
            return Err(write_error(format!("reserved evidence path '{relative}'")));
        }
        let limits = self.limits.get();
        let used_count = self.used_count.get();
        if used_count >= limits.max_artifacts {
            self.record_overflow(
                relative,
                "count_limit",
                bytes.len(),
                0,
                limits.max_artifacts,
            );
            return Ok((Vec::new(), true, false));
        }
        let used_bytes = self.used_bytes.get();
        let remaining = limits.bundle_bytes.saturating_sub(used_bytes);
        let allow = limits.single_bytes.min(remaining);
        let truncated = bytes.len() > allow;
        let stored = if truncated {
            bytes[..allow].to_vec()
        } else {
            bytes.to_vec()
        };
        if truncated {
            let reason = if allow < limits.single_bytes {
                "bundle_limit"
            } else {
                "single_artifact_limit"
            };
            self.record_overflow(relative, reason, bytes.len(), stored.len(), allow);
        }
        write_atomic(&self.staging_dir.join(relative), &stored)?;
        self.used_bytes.set(used_bytes.saturating_add(stored.len()));
        self.used_count.set(used_count.saturating_add(1));
        Ok((stored, truncated, true))
    }

    pub fn append_event(&self, event: &mut RunEvent) -> Result<(), StageError> {
        durable::tag(
            "evidence.append_event",
            DurableWriteClass::Authoritative,
            self.append_event_inner(event),
        )
    }

    fn append_event_inner(&self, event: &mut RunEvent) -> Result<(), StageError> {
        if event.run_id != self.run_id || event.mode != self.mode {
            return Err(evidence_error(
                ErrorCode::HarnessInvariantViolation,
                "event identity does not match evidence writer",
            ));
        }
        let next = self.next_event_seq.get().saturating_add(1);
        event.run_seq = next;
        event.ts = format_timestamp(event.ts_unix);
        event.event_id = format!("evt-{}-{next}", self.run_id);
        let redactor = &self.redactor;
        event.ts = redactor.scrub_str(&event.ts);
        event.event_id = redactor.scrub_str(&event.event_id);
        event.event_type = redactor.scrub_str(&event.event_type);
        event.stage = redactor.scrub_str(&event.stage);
        event.run_id = redactor.scrub_str(&event.run_id);
        if let Some(test) = &event.test {
            event.test = Some(redactor.scrub_str(test));
        }
        if let Some(action) = &event.action {
            event.action = Some(redactor.scrub_str(action));
        }
        if let Some(code) = &event.code {
            event.code = Some(redactor.scrub_str(code));
        }
        if let Some(class) = &event.error_class {
            event.error_class = Some(redactor.scrub_str(class));
        }
        if let Some(correlation) = &event.correlation_id {
            event.correlation_id = Some(redactor.scrub_str(correlation));
        }
        event.severity = redactor.scrub_str(&event.severity);
        event.message = redactor.scrub_str(&event.message);
        event.data = redactor.scrub_value(&event.data);
        let mut line = serde_json::to_string(event)
            .map_err(|error| write_error(format!("serialize run event: {error}")))?;
        line.push('\n');
        let path = self.staging_dir.join("events.ndjson");
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|error| write_error(format!("open events file: {error}")))?;
        file.write_all(line.as_bytes())
            .map_err(|error| write_error(format!("append run event: {error}")))?;
        self.next_event_seq.set(next);
        Ok(())
    }

    pub fn flush_events(&self) -> Result<(), StageError> {
        durable::tag(
            "evidence.events_flush",
            DurableWriteClass::Authoritative,
            self.flush_events_inner(),
        )
    }

    fn flush_events_inner(&self) -> Result<(), StageError> {
        let path = self.staging_dir.join("events.ndjson");
        let file = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .map_err(|error| write_error(format!("open events file for sync: {error}")))?;
        file.sync_all()
            .map_err(|error| write_error(format!("sync run events: {error}")))?;
        durable::observe("evidence.events_flush", DurableWriteClass::Authoritative)
            .map_err(|error| write_error(format!("flush run events: {error}")))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "artifact recording captures identity, source, privacy and stored bytes together"
    )]
    pub fn add_artifact(
        &self,
        test_id: Option<&str>,
        attempt: Option<u32>,
        source_path: Option<&str>,
        filename: &str,
        media_type: &str,
        privacy_class: ArtifactPrivacy,
        bytes: &[u8],
        options: ArtifactWriteOptions,
    ) -> Result<ArtifactRecord, StageError> {
        let seq = self.next_artifact_seq.get().saturating_add(1);
        self.next_artifact_seq.set(seq);
        let artifact_id = format!("a-{seq:03}");
        let relative = format!("artifacts/{artifact_id}_{}", sanitize_filename(filename));
        let (stored, budget_truncated, admitted) = self.write_budgeted(&relative, bytes)?;
        let record = ArtifactRecord {
            artifact_id,
            test_id: test_id.map(str::to_owned),
            attempt,
            selector: None,
            source_path: source_path.map(str::to_owned),
            path: if admitted { relative } else { String::new() },
            media_type: media_type.to_owned(),
            bytes: u64::try_from(stored.len()).unwrap_or(u64::MAX),
            sha256: sha256_hex(&stored),
            privacy_class,
            redaction: options.redaction_label(),
            truncated: options.truncated || budget_truncated,
        };
        if admitted {
            self.artifacts
                .try_borrow_mut()
                .map_err(|_| write_error("artifact store is busy"))?
                .push(record.clone());
        }
        Ok(record)
    }

    pub fn add_visual_artifact(
        &self,
        test_id: Option<&str>,
        attempt: Option<u32>,
        selector: &str,
        extension: &str,
        media_type: &str,
        bytes: &[u8],
    ) -> Result<ArtifactRecord, StageError> {
        let seq = self.next_artifact_seq.get().saturating_add(1);
        self.next_artifact_seq.set(seq);
        let artifact_id = format!("a-{seq:03}");
        let ext = sanitize_filename(extension).trim_matches('.').to_owned();
        let relative = if ext.is_empty() {
            format!("screenshots/{artifact_id}.bin")
        } else {
            format!("screenshots/{artifact_id}.{ext}")
        };
        let (stored, budget_truncated, admitted) = self.write_budgeted(&relative, bytes)?;
        let record = ArtifactRecord {
            artifact_id,
            test_id: test_id.map(str::to_owned),
            attempt,
            selector: Some(selector.to_owned()),
            source_path: None,
            path: if admitted { relative } else { String::new() },
            media_type: if media_type.is_empty() {
                String::from("application/octet-stream")
            } else {
                media_type.to_owned()
            },
            bytes: u64::try_from(stored.len()).unwrap_or(u64::MAX),
            sha256: sha256_hex(&stored),
            privacy_class: ArtifactPrivacy::SensitiveVisual,
            redaction: String::from("none"),
            truncated: budget_truncated,
        };
        if admitted {
            self.artifacts
                .try_borrow_mut()
                .map_err(|_| write_error("artifact store is busy"))?
                .push(record.clone());
        }
        Ok(record)
    }

    pub fn add_capture(&self, decision: CaptureDecision) -> Result<(), StageError> {
        self.captures
            .try_borrow_mut()
            .map_err(|_| write_error("capture store is busy"))?
            .push(decision);
        Ok(())
    }

    pub fn seal(
        self,
        run: &RunRecord,
        verdict: &Verdict,
        provenance: &Provenance,
        fingerprint: &EvidenceFingerprint,
        cleanup: &CleanupRecord,
    ) -> Result<SealedBundle, StageError> {
        let run_id = self.run_id.clone();
        let mode = self.mode;
        self.seal_inner(
            run,
            verdict,
            provenance,
            fingerprint,
            cleanup,
            &run_id,
            mode,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "sealing writes the run documents together with the writer identity in one transaction"
    )]
    fn seal_inner(
        self,
        run: &RunRecord,
        verdict: &Verdict,
        provenance: &Provenance,
        fingerprint: &EvidenceFingerprint,
        cleanup: &CleanupRecord,
        run_id: &str,
        mode: ModeId,
    ) -> Result<SealedBundle, StageError> {
        if run.run_id != run_id || run.mode != mode {
            return Err(evidence_error(
                ErrorCode::HarnessInvariantViolation,
                "run record does not match evidence writer",
            ));
        }
        if verdict.run_id != self.run_id || verdict.mode != self.mode {
            return Err(evidence_error(
                ErrorCode::HarnessInvariantViolation,
                "verdict does not match evidence writer",
            ));
        }
        if provenance.run_id != self.run_id
            || fingerprint.mode_metadata.run_id != self.run_id
            || cleanup.run_id != self.run_id
        {
            return Err(evidence_error(
                ErrorCode::HarnessInvariantViolation,
                "evidence documents do not share the run_id",
            ));
        }
        let artifacts = self
            .artifacts
            .try_borrow()
            .map_err(|_| write_error("artifact store is busy"))?
            .clone();
        let captures = self
            .captures
            .try_borrow()
            .map_err(|_| write_error("capture store is busy"))?
            .clone();
        write_json_atomic(
            &self.staging_dir.join("artifacts/manifest.json"),
            &ArtifactManifest::new(&self.run_id, artifacts),
        )?;
        write_json_atomic(
            &self.staging_dir.join("capture.json"),
            &CaptureRecord::new(&self.run_id, captures),
        )?;
        let measurements = self
            .measurements
            .try_borrow()
            .map_err(|_| write_error("measurement store is busy"))?
            .clone();
        if let Some(doc) = &measurements {
            doc.validate(&self.run_id)?;
            write_json_atomic(&self.staging_dir.join("measurements.json"), doc)?;
        }
        write_json_atomic(&self.staging_dir.join("cleanup.json"), cleanup)?;
        write_json_atomic(&self.staging_dir.join("verdict.json"), verdict)?;
        let redacted_provenance = self.redacted_provenance(provenance);
        write_json_atomic(
            &self.staging_dir.join("provenance.json"),
            &redacted_provenance,
        )?;
        write_json_atomic(&self.staging_dir.join("fingerprint.json"), fingerprint)?;
        let mut final_run = run.clone();
        if matches!(
            final_run.state,
            RunState::Open | RunState::NotRun | RunState::Running | RunState::Finalizing
        ) {
            final_run.state = if verdict.result == RunResult::Incomplete {
                RunState::Incomplete
            } else {
                RunState::Completed
            };
        }
        final_run.files = RunFiles::canonical();
        if measurements.is_some() {
            final_run.files.measurements = Some(String::from("measurements.json"));
        }
        let redacted_run = self.redacted_run(&final_run);
        write_json_atomic(&self.staging_dir.join("run.json"), &redacted_run)?;
        self.flush_events()?;
        let mode_marker = self.staging_dir.join(".mode");
        if mode_marker.exists() {
            fs::remove_file(&mode_marker).map_err(|error| {
                durable::tag_error(
                    write_error(format!("remove staging mode marker: {error}")),
                    "evidence.seal_published",
                    DurableWriteClass::Authoritative,
                )
            })?;
        }
        let integrity = compute_integrity(&self.staging_dir)?;
        write_json_atomic(&self.staging_dir.join("integrity.json"), &integrity)?;
        durable::tag(
            "evidence.seal_published",
            DurableWriteClass::Authoritative,
            sync_bundle_files(&self.staging_dir),
        )?;
        durable::tag(
            "evidence.seal_published",
            DurableWriteClass::Authoritative,
            fsync_dir(&self.staging_dir),
        )?;
        let parent = self.evidence_root.join("runs").join(self.mode.as_str());
        let final_path = parent.join(&self.run_id);
        if final_path.exists() {
            return Err(write_error(format!(
                "sealed evidence bundle already exists for {}",
                self.run_id
            )));
        }
        if let Err(error) = fs::rename(&self.staging_dir, &final_path) {
            return Err(durable::tag_error(
                write_error(format!("publish sealed bundle atomically: {error}")),
                "evidence.seal_published",
                DurableWriteClass::Authoritative,
            ));
        }
        if let Some(staging_parent) = self.staging_dir.parent() {
            durable::tag(
                "evidence.seal_published",
                DurableWriteClass::Authoritative,
                fsync_dir(staging_parent),
            )?;
        }
        mark_read_only_tree(&final_path)?;
        durable::tag(
            "evidence.seal_published",
            DurableWriteClass::Authoritative,
            fsync_dir(&parent),
        )?;
        durable::observe("evidence.seal_published", DurableWriteClass::Authoritative).map_err(
            |error| {
                durable::tag_error(
                    write_error(format!("publish sealed bundle: {error}")),
                    "evidence.seal_published",
                    DurableWriteClass::Authoritative,
                )
            },
        )?;
        Ok(SealedBundle {
            run_id: self.run_id.clone(),
            mode: self.mode,
            path: final_path,
            integrity,
        })
    }
}

fn sync_bundle_files(dir: &Path) -> Result<(), StageError> {
    for entry in fs::read_dir(dir)
        .map_err(|error| write_error(format!("read bundle directory for sync: {error}")))?
    {
        let entry = entry.map_err(|error| write_error(format!("read bundle entry: {error}")))?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| write_error(format!("stat bundle entry: {error}")))?;
        if metadata.is_dir() {
            sync_bundle_files(&path)?;
            fsync_dir(&path)?;
        } else if metadata.is_file() {
            let file = fs::File::open(&path)
                .map_err(|error| write_error(format!("open bundle file for sync: {error}")))?;
            file.sync_all()
                .map_err(|error| write_error(format!("fsync bundle file: {error}")))?;
        }
    }
    Ok(())
}

fn mark_read_only_tree(root: &Path) -> Result<(), StageError> {
    durable::tag(
        "evidence.chmod_tree",
        DurableWriteClass::Authoritative,
        mark_read_only_tree_inner(root),
    )
}

fn mark_read_only_tree_inner(root: &Path) -> Result<(), StageError> {
    fn apply(path: &Path) -> Result<(), StageError> {
        let metadata = fs::symlink_metadata(path)
            .map_err(|error| write_error(format!("stat sealed path: {error}")))?;
        if metadata.file_type().is_symlink() {
            return Err(write_error("sealed evidence bundle contains a symlink"));
        }
        if metadata.is_dir() {
            let entries = fs::read_dir(path)
                .map_err(|error| write_error(format!("read sealed directory: {error}")))?;
            for entry in entries {
                let entry =
                    entry.map_err(|error| write_error(format!("read sealed entry: {error}")))?;
                apply(&entry.path())?;
            }
        }
        let mut permissions = metadata.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            permissions.set_mode(if metadata.is_dir() { 0o500 } else { 0o400 });
        }
        #[cfg(not(unix))]
        {
            permissions.set_readonly(true);
        }
        fs::set_permissions(path, permissions)
            .map_err(|error| write_error(format!("sealed permissions: {error}")))
    }
    apply(root)?;
    durable::observe("evidence.chmod_tree", DurableWriteClass::Authoritative)
        .map_err(|error| write_error(format!("seal bundle permissions: {error}")))?;
    Ok(())
}

fn collect_relative_files(root: &Path) -> Result<Vec<String>, StageError> {
    let mut files = Vec::new();
    collect_relative_files_inner(root, root, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_relative_files_inner(
    base: &Path,
    current: &Path,
    out: &mut Vec<String>,
) -> Result<(), StageError> {
    let entries = fs::read_dir(current).map_err(|error| {
        integrity_error(format!(
            "read evidence directory {}: {error}",
            current.display()
        ))
    })?;
    let mut sorted: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            integrity_error(format!(
                "read evidence directory {}: {error}",
                current.display()
            ))
        })?;
        sorted.push(entry.path());
    }
    sorted.sort();
    for path in sorted {
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            integrity_error(format!("stat evidence file {}: {error}", path.display()))
        })?;
        if metadata.file_type().is_symlink() {
            return Err(integrity_error("evidence bundle contains a symlink")
                .with_details(serde_json::json!({"path": relative_display(base, &path)})));
        }
        if metadata.is_dir() {
            collect_relative_files_inner(base, &path, out)?;
        } else if metadata.is_file() {
            out.push(relative_display(base, &path));
        }
    }
    Ok(())
}

fn relative_display(base: &Path, path: &Path) -> String {
    path.strip_prefix(base)
        .unwrap_or(path)
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => Some(value.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn compute_integrity(staging_dir: &Path) -> Result<IntegrityManifest, StageError> {
    let files = collect_relative_files(staging_dir)?;
    let mut entries = Vec::new();
    for relative in files {
        if relative == "integrity.json" || relative.ends_with(".tmp") {
            continue;
        }
        if !safe_relative(&relative) {
            return Err(integrity_error(format!(
                "bundle path escapes root '{relative}'"
            )));
        }
        let path = staging_dir.join(&relative);
        let (bytes, sha256) = stream_file_sha256(&path)
            .map_err(|error| integrity_error(format!("read bundle file: {error}")))?;
        entries.push(IntegrityEntry {
            path: relative,
            bytes,
            sha256,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(IntegrityManifest {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        kind: String::from(EVIDENCE_KIND_INTEGRITY),
        algorithm: String::from("sha256"),
        signature: None,
        files: entries,
    })
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, StageError> {
    let text = fs::read_to_string(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            integrity_error(format!("missing evidence file {}", path.display()))
                .with_details(serde_json::json!({"path": path.display().to_string()}))
        } else {
            integrity_error(format!("read evidence file {}: {error}", path.display()))
        }
    })?;
    serde_json::from_str(&text).map_err(|error| {
        schema_error(format!(
            "invalid evidence json in {}: {error}",
            path.display()
        ))
    })
}

fn check_schema_version(value: u32, kind: &str) -> Result<(), StageError> {
    if value != EVIDENCE_SCHEMA_VERSION {
        return Err(schema_error(format!(
            "unsupported evidence schema_version {value} in {kind}"
        )));
    }
    Ok(())
}

struct VerifyCacheEntry {
    verified: VerifiedBundle,
}

fn verify_cache() -> &'static std::sync::Mutex<BTreeMap<String, VerifyCacheEntry>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<BTreeMap<String, VerifyCacheEntry>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
}

fn bundle_metadata_fingerprint(bundle_dir: &Path) -> Result<String, StageError> {
    let mut parts = String::new();
    let mut stack = vec![bundle_dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let meta = fs::symlink_metadata(&current).map_err(|error| {
            integrity_error(format!("stat evidence path {}: {error}", current.display()))
        })?;
        let relative = current
            .strip_prefix(bundle_dir)
            .unwrap_or(&current)
            .to_string_lossy()
            .into_owned();
        if meta.file_type().is_symlink() {
            return Err(integrity_error(format!(
                "evidence bundle contains symlink {}",
                current.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            parts.push_str(&format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                relative,
                meta.dev(),
                meta.ino(),
                meta.mode(),
                meta.len(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec(),
            ));
        }
        #[cfg(not(unix))]
        {
            let modified = meta
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            parts.push_str(&format!("{}|{}|{}\n", relative, meta.len(), modified));
        }
        if meta.is_dir() {
            let entries = fs::read_dir(&current).map_err(|error| {
                integrity_error(format!(
                    "read evidence directory {}: {error}",
                    current.display()
                ))
            })?;
            let mut children = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|error| {
                    integrity_error(format!(
                        "read evidence directory {}: {error}",
                        current.display()
                    ))
                })?;
                children.push(entry.path());
            }
            children.sort();
            stack.extend(children.into_iter().rev());
        }
    }
    Ok(sha256_hex(parts.as_bytes()))
}

pub fn verify_bundle(bundle_dir: &Path) -> Result<VerifiedBundle, StageError> {
    let bundle_meta = fs::symlink_metadata(bundle_dir).map_err(|error| {
        integrity_error(format!(
            "read evidence bundle {}: {error}",
            bundle_dir.display()
        ))
    })?;
    if !bundle_meta.is_dir() || bundle_meta.file_type().is_symlink() {
        return Err(integrity_error("evidence bundle path is not a directory"));
    }
    let integrity_path = bundle_dir.join("integrity.json");
    let integrity_text = fs::read_to_string(&integrity_path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            integrity_error(format!(
                "missing evidence file {}",
                integrity_path.display()
            ))
        } else {
            integrity_error(format!(
                "read evidence file {}: {error}",
                integrity_path.display()
            ))
        }
    })?;
    let integrity_hash = sha256_hex(integrity_text.as_bytes());
    let integrity: IntegrityManifest = serde_json::from_str(&integrity_text).map_err(|error| {
        schema_error(format!(
            "invalid evidence json in {}: {error}",
            integrity_path.display()
        ))
    })?;
    check_schema_version(integrity.schema_version, EVIDENCE_KIND_INTEGRITY)?;
    if integrity.kind != EVIDENCE_KIND_INTEGRITY || integrity.algorithm != "sha256" {
        return Err(schema_error(
            "integrity manifest has an unsupported kind or algorithm",
        ));
    }
    let metadata_fingerprint = bundle_metadata_fingerprint(bundle_dir)?;
    let cache_key = format!(
        "{}|{}|{}",
        bundle_dir.to_string_lossy(),
        integrity_hash,
        metadata_fingerprint
    );
    if let Ok(cache) = verify_cache().lock() {
        if let Some(entry) = cache.get(&cache_key) {
            return Ok(entry.verified.clone());
        }
    }
    let mut previous: Option<&str> = None;
    for entry in &integrity.files {
        if !safe_relative(&entry.path) {
            return Err(integrity_error(format!(
                "integrity manifest contains invalid path '{}'",
                entry.path
            )));
        }
        if entry.path == "integrity.json" {
            return Err(integrity_error("integrity manifest must not list itself"));
        }
        if let Some(prev) = previous {
            if prev >= entry.path.as_str() {
                return Err(integrity_error(
                    "integrity manifest entries must be unique and sorted",
                ));
            }
        }
        previous = Some(entry.path.as_str());
        let path = bundle_dir.join(&entry.path);
        let metadata = fs::symlink_metadata(&path).map_err(|_| {
            integrity_error(format!(
                "integrity manifest references missing file '{}'",
                entry.path
            ))
            .with_details(serde_json::json!({"path": entry.path}))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(integrity_error(format!(
                "bundle entry '{}' is not a regular file",
                entry.path
            ))
            .with_details(serde_json::json!({"path": entry.path})));
        }
        let (bytes, sha256) = stream_file_sha256(&path).map_err(|error| {
            integrity_error(format!("read bundle file {}: {error}", path.display()))
                .with_details(serde_json::json!({"path": path.display().to_string()}))
        })?;
        if bytes != entry.bytes {
            return Err(
                integrity_error(format!("bundle file '{}' size mismatch", entry.path))
                    .with_details(serde_json::json!({"path": entry.path})),
            );
        }
        if sha256 != entry.sha256 {
            return Err(
                integrity_error(format!("bundle file '{}' hash mismatch", entry.path))
                    .with_details(serde_json::json!({"path": entry.path})),
            );
        }
    }
    let actual = collect_relative_files(bundle_dir)?;
    let listed: Vec<String> = integrity
        .files
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    for path in &actual {
        if path == "integrity.json" {
            continue;
        }
        if !listed.contains(path) {
            return Err(
                integrity_error(format!("bundle contains unmanifested file '{path}'"))
                    .with_details(serde_json::json!({"path": path})),
            );
        }
    }
    let run: RunRecord = read_json(&bundle_dir.join("run.json"))?;
    check_schema_version(run.schema_version, EVIDENCE_KIND_RUN)?;
    if run.kind != EVIDENCE_KIND_RUN {
        return Err(schema_error("run.json has an invalid kind"));
    }
    let verdict: Verdict = read_json(&bundle_dir.join("verdict.json"))?;
    check_schema_version(verdict.schema_version, EVIDENCE_KIND_VERDICT)?;
    if verdict.kind != EVIDENCE_KIND_VERDICT {
        return Err(schema_error("verdict.json has an invalid kind"));
    }
    let provenance: Provenance = read_json(&bundle_dir.join("provenance.json"))?;
    check_schema_version(provenance.schema_version, EVIDENCE_KIND_PROVENANCE)?;
    if provenance.kind != EVIDENCE_KIND_PROVENANCE {
        return Err(schema_error("provenance.json has an invalid kind"));
    }
    let fingerprint: EvidenceFingerprint = read_json(&bundle_dir.join("fingerprint.json"))?;
    check_schema_version(fingerprint.schema_version, EVIDENCE_KIND_FINGERPRINT)?;
    if fingerprint.kind != EVIDENCE_KIND_FINGERPRINT {
        return Err(schema_error("fingerprint.json has an invalid kind"));
    }
    let cleanup: CleanupRecord = read_json(&bundle_dir.join("cleanup.json"))?;
    check_schema_version(cleanup.schema_version, EVIDENCE_KIND_CLEANUP)?;
    if cleanup.kind != EVIDENCE_KIND_CLEANUP {
        return Err(schema_error("cleanup.json has an invalid kind"));
    }
    let capture: CaptureRecord = read_json(&bundle_dir.join("capture.json"))?;
    check_schema_version(capture.schema_version, EVIDENCE_KIND_CAPTURE)?;
    if capture.kind != EVIDENCE_KIND_CAPTURE {
        return Err(schema_error("capture.json has an invalid kind"));
    }
    let artifacts: ArtifactManifest = read_json(&bundle_dir.join("artifacts/manifest.json"))?;
    check_schema_version(artifacts.schema_version, EVIDENCE_KIND_ARTIFACTS)?;
    if artifacts.kind != EVIDENCE_KIND_ARTIFACTS {
        return Err(schema_error("artifacts/manifest.json has an invalid kind"));
    }
    if verdict.run_id != run.run_id
        || provenance.run_id != run.run_id
        || fingerprint.mode_metadata.run_id != run.run_id
        || cleanup.run_id != run.run_id
        || capture.run_id != run.run_id
        || artifacts.run_id != run.run_id
    {
        return Err(schema_error("evidence documents disagree on run_id"));
    }
    if verdict.mode != run.mode || fingerprint.mode_metadata.mode != run.mode {
        return Err(schema_error("evidence documents disagree on mode"));
    }
    let mut seen_artifacts = std::collections::BTreeSet::new();
    for artifact in &artifacts.artifacts {
        if !safe_relative(&artifact.path) {
            return Err(integrity_error(format!(
                "artifact manifest contains invalid path '{}'",
                artifact.path
            )));
        }
        if !seen_artifacts.insert(artifact.artifact_id.as_str()) {
            return Err(schema_error(format!(
                "artifact manifest contains duplicate id '{}'",
                artifact.artifact_id
            )));
        }
        let artifact_path = bundle_dir.join(&artifact.path);
        if !artifact_path.is_file() {
            return Err(integrity_error(format!(
                "artifact '{}' missing from bundle",
                artifact.path
            )));
        }
        let (bytes, sha256) = stream_file_sha256(&artifact_path).map_err(|error| {
            integrity_error(format!("read artifact '{}': {error}", artifact.path))
        })?;
        if bytes != artifact.bytes || sha256 != artifact.sha256 {
            return Err(integrity_error(format!(
                "artifact '{}' metadata does not match stored bytes",
                artifact.path
            )));
        }
    }
    let measurements_path = bundle_dir.join("measurements.json");
    let measurements = if measurements_path.exists() {
        let doc: MeasurementsDocument = read_json(&measurements_path)?;
        doc.validate(&run.run_id)?;
        Some(doc)
    } else {
        None
    };
    if run.files.measurements.is_some() && measurements.is_none() {
        return Err(integrity_error(
            "run.json references measurements.json but it is missing",
        ));
    }
    if let Some(file) = &run.files.measurements {
        if !safe_relative(file) || file != "measurements.json" {
            return Err(schema_error(
                "run.json has an invalid measurements file ref",
            ));
        }
    }
    let import_path = bundle_dir.join("import.json");
    let import = if import_path.exists() {
        let record: ImportRecord = read_json(&import_path)?;
        if record.schema_version != EVIDENCE_SCHEMA_VERSION
            || record.kind != EVIDENCE_KIND_IMPORT
            || record.run_id != run.run_id
            || record.provenance != "imported"
        {
            return Err(schema_error(
                "import.json has invalid schema, kind, run_id or trust",
            ));
        }
        Some(record)
    } else {
        None
    };
    let events_file = fs::File::open(bundle_dir.join("events.ndjson"))
        .map_err(|error| schema_error(format!("read events.ndjson: {error}")))?;
    let mut events_reader = BufReader::new(events_file);
    let mut last_seq = 0u64;
    let mut line = String::new();
    let mut line_number = 0usize;
    loop {
        line.clear();
        let read = events_reader
            .read_line(&mut line)
            .map_err(|error| schema_error(format!("read events.ndjson: {error}")))?;
        if read == 0 {
            break;
        }
        line_number += 1;
        if line.trim().is_empty() {
            continue;
        }
        let event: RunEvent = serde_json::from_str(line.trim())
            .map_err(|error| schema_error(format!("events.ndjson line {line_number}: {error}")))?;
        check_schema_version(event.schema_version, "event")?;
        if event.run_id != run.run_id || event.run_seq <= last_seq {
            return Err(schema_error(format!(
                "events.ndjson line {line_number} has non-monotonic sequence or wrong run_id"
            )));
        }
        last_seq = event.run_seq;
    }
    let verified = VerifiedBundle {
        run_id: run.run_id.clone(),
        mode: run.mode,
        result: verdict.result,
        verdict,
        run,
        artifacts: Some(artifacts),
        measurements,
        import,
        path: bundle_dir.to_path_buf(),
    };
    if let Ok(mut cache) = verify_cache().lock() {
        if cache.len() >= 64 {
            cache.clear();
        }
        cache.insert(
            cache_key,
            VerifyCacheEntry {
                verified: verified.clone(),
            },
        );
    }
    Ok(verified)
}

fn read_light_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, StageError> {
    let text = fs::read_to_string(path).map_err(|error| {
        integrity_error(format!("read evidence file {}: {error}", path.display()))
    })?;
    #[cfg(feature = "test-hooks")]
    record_lightweight_read();
    serde_json::from_str(&text).map_err(|error| {
        schema_error(format!(
            "invalid evidence json in {}: {error}",
            path.display()
        ))
    })
}

fn invalid_summary(
    mode: ModeId,
    run_id: String,
    path: PathBuf,
    error: StageError,
) -> BundleSummary {
    BundleSummary {
        run_id,
        mode,
        result: None,
        verified: false,
        path,
        schema: String::from("v2"),
        created_at: None,
        provenance: String::from("unknown"),
        summary: None,
        integrity: String::from("unknown"),
        error: Some(error.message.clone()),
    }
}

fn light_bundle_summary(
    path: &Path,
    mode: ModeId,
    dir_name: &str,
) -> Result<BundleSummary, StageError> {
    let run: RunRecord = read_light_json(&path.join("run.json"))?;
    check_schema_version(run.schema_version, EVIDENCE_KIND_RUN)?;
    if run.kind != EVIDENCE_KIND_RUN {
        return Err(schema_error(format!(
            "{} has an invalid run.json kind",
            path.display()
        )));
    }
    if run.run_id != dir_name {
        return Err(schema_error(format!(
            "{} run.json run_id '{}' does not match directory '{}'",
            path.display(),
            run.run_id,
            dir_name
        )));
    }
    if run.mode != mode {
        return Err(schema_error(format!(
            "{} run.json mode '{}' does not match mode directory '{}'",
            path.display(),
            run.mode,
            mode
        )));
    }
    let verdict: Verdict = read_light_json(&path.join("verdict.json"))?;
    check_schema_version(verdict.schema_version, EVIDENCE_KIND_VERDICT)?;
    if verdict.kind != EVIDENCE_KIND_VERDICT {
        return Err(schema_error(format!(
            "{} has an invalid verdict.json kind",
            path.display()
        )));
    }
    if verdict.run_id != run.run_id || verdict.mode != run.mode {
        return Err(schema_error(format!(
            "{} verdict.json disagrees with run.json",
            path.display()
        )));
    }
    let import_path = path.join("import.json");
    let trust = match fs::read_to_string(&import_path) {
        Ok(text) => {
            #[cfg(feature = "test-hooks")]
            record_lightweight_read();
            let record: ImportRecord = serde_json::from_str(&text).map_err(|error| {
                schema_error(format!(
                    "invalid import.json in {}: {error}",
                    import_path.display()
                ))
            })?;
            if record.schema_version != EVIDENCE_SCHEMA_VERSION
                || record.kind != EVIDENCE_KIND_IMPORT
                || record.run_id != run.run_id
                || record.provenance != "imported"
            {
                return Err(schema_error(format!(
                    "invalid import.json metadata in {}",
                    import_path.display()
                )));
            }
            String::from("imported")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::from("local"),
        Err(error) => {
            return Err(integrity_error(format!(
                "read evidence file {}: {error}",
                import_path.display()
            )))
        }
    };
    Ok(BundleSummary {
        run_id: run.run_id,
        mode: run.mode,
        result: Some(verdict.result),
        verified: false,
        path: path.to_path_buf(),
        schema: String::from("v2"),
        created_at: Some(run.created_at),
        provenance: trust,
        summary: Some(verdict.summary),
        integrity: String::from("not_checked"),
        error: None,
    })
}

/// Lightweight v2 bundle enumeration from `run.json`/`verdict.json` only. This never reads
/// artifact bytes or re-verifies integrity; use `verify_bundle` for byte-level verification.
pub fn list_bundles(evidence_root: &Path) -> Result<Vec<BundleSummary>, StageError> {
    let mut summaries = Vec::new();
    for mode in ModeId::ALL {
        let mode_dir = evidence_root.join("runs").join(mode.as_str());
        let entries = match fs::read_dir(&mode_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(integrity_error(format!(
                    "read evidence directory {}: {error}",
                    mode_dir.display()
                )))
            }
        };
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| {
                integrity_error(format!(
                    "read evidence directory {}: {error}",
                    mode_dir.display()
                ))
            })?;
            paths.push(entry.path());
        }
        paths.sort();
        for path in paths {
            let meta = fs::symlink_metadata(&path).map_err(|error| {
                integrity_error(format!("stat evidence bundle {}: {error}", path.display()))
            })?;
            if !meta.is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            let dir_name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let summary = match light_bundle_summary(&path, *mode, &dir_name) {
                Ok(summary) => summary,
                Err(error) => invalid_summary(*mode, dir_name, path, error),
            };
            summaries.push(summary);
        }
    }
    summaries.sort_by(|a, b| b.run_id.cmp(&a.run_id).then_with(|| a.path.cmp(&b.path)));
    Ok(summaries)
}

/// Summarize one bundle directory `runs/<mode>/<id>` without listing its siblings.
pub fn bundle_summary_at(bundle_dir: &Path) -> Result<BundleSummary, StageError> {
    let dir_name = bundle_dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| {
            integrity_error(format!("bundle path {} has no name", bundle_dir.display()))
        })?;
    let mode_name = bundle_dir
        .parent()
        .and_then(Path::file_name)
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| {
            integrity_error(format!("bundle path {} has no mode", bundle_dir.display()))
        })?;
    let mode = ModeId::ALL
        .iter()
        .find(|mode| mode.as_str() == mode_name)
        .copied()
        .ok_or_else(|| {
            integrity_error(format!(
                "bundle path {} is not under runs/<mode>",
                bundle_dir.display()
            ))
        })?;
    Ok(match light_bundle_summary(bundle_dir, mode, &dir_name) {
        Ok(summary) => summary,
        Err(error) => invalid_summary(mode, dir_name, bundle_dir.to_path_buf(), error),
    })
}

fn recovery_metadata(run_id: &str, mode: ModeId) -> ModeMetadata {
    let contract = BuiltinModeContract::new(mode);
    let facts = HostFacts::unprobed();
    let observation = contract.probe(&facts);
    let ctx = RunContext::new(run_id, "stage.recover");
    let environment = EnvironmentMetadata::for_run(run_id, "en_US.UTF-8", "UTC", "US");
    contract
        .metadata(&ctx, &observation, &environment)
        .unwrap_or_else(|_| mode::metadata(&ctx, &observation, &environment))
}

fn file_mtime_unix(path: &Path) -> u64 {
    fs::symlink_metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn read_mode_marker(staging: &Path) -> Option<ModeId> {
    fs::read_to_string(staging.join(".mode"))
        .ok()
        .and_then(|text| text.trim().parse::<ModeId>().ok())
}

fn recover_one_staging(
    evidence_root: &Path,
    staging: &Path,
    run_id: &str,
    now_unix: u64,
    stale_after_secs: u64,
    ensure_dir: &dyn Fn(&Path) -> Result<(), StageError>,
) -> Result<Option<RecoveredStaging>, StageError> {
    recover_one_staging_inner(
        evidence_root,
        staging,
        run_id,
        now_unix,
        stale_after_secs,
        ensure_dir,
    )
}

fn recover_write_error(error: StageError) -> StageError {
    durable::tag_error(
        error,
        "evidence.recover_rename",
        DurableWriteClass::Authoritative,
    )
}

fn recover_one_staging_inner(
    evidence_root: &Path,
    staging: &Path,
    run_id: &str,
    now_unix: u64,
    stale_after_secs: u64,
    ensure_dir: &dyn Fn(&Path) -> Result<(), StageError>,
) -> Result<Option<RecoveredStaging>, StageError> {
    let existing_run = fs::read_to_string(staging.join("run.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<RunRecord>(&text).ok());
    let created_unix = existing_run
        .as_ref()
        .and_then(|run| parse_timestamp(&run.created_at))
        .unwrap_or_else(|| file_mtime_unix(staging));
    if now_unix < created_unix.saturating_add(stale_after_secs) {
        return Ok(None);
    }
    let Some(mode) = existing_run
        .as_ref()
        .map(|run| run.mode)
        .or_else(|| read_mode_marker(staging))
    else {
        return Ok(None);
    };
    let destination_dir = evidence_root.join("runs").join(mode.as_str());
    let destination = destination_dir.join(run_id);
    if destination.exists() {
        return Ok(None);
    }
    let last_known_phase = existing_run
        .as_ref()
        .map(|run| run.state.as_str().to_owned())
        .unwrap_or_else(|| String::from("staging"));
    let mut run = existing_run.unwrap_or_else(|| {
        RunRecord::new(
            run_id,
            "unknown",
            run_id,
            mode,
            created_unix,
            Selection::default(),
        )
    });
    let recovery = RecoveryRecord {
        reason: String::from("stale_staging"),
        recovered_at: format_timestamp(now_unix),
        last_known_phase,
    };
    run.state = RunState::Incomplete;
    run.recovery = Some(recovery.clone());
    run.files = RunFiles::canonical();

    let fingerprint: EvidenceFingerprint = fs::read_to_string(staging.join("fingerprint.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<EvidenceFingerprint>(&text).ok())
        .filter(|value| {
            value.schema_version == EVIDENCE_SCHEMA_VERSION && value.mode_metadata.run_id == run_id
        })
        .unwrap_or_else(|| {
            EvidenceFingerprint::new(
                recovery_metadata(run_id, mode),
                FingerprintExtensions {
                    backend: BackendIdentity::unknown(),
                    os: Observation::unprobed(),
                    display_identity: Value::String(String::from("unknown")),
                    host_key: Observation::unprobed(),
                    sip: Observation::unprobed(),
                },
            )
        });
    let provenance: Provenance = fs::read_to_string(staging.join("provenance.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Provenance>(&text).ok())
        .filter(|value| value.schema_version == EVIDENCE_SCHEMA_VERSION && value.run_id == run_id)
        .unwrap_or_else(|| {
            Provenance::new(
                run_id,
                env!("CARGO_PKG_VERSION"),
                "unknown",
                run.selection.plan_hash.clone(),
                run.selection.profile.clone(),
            )
        });
    let cleanup_report = CleanupReport::failed(
        vec![CleanupStep::failed(
            "recovery",
            ErrorCode::CleanupIncomplete,
            "run interrupted before cleanup completed",
        )],
        crate::error::ResidualState::default(),
    );
    let cleanup = CleanupRecord::new(run_id, cleanup_report.clone());
    let partial_state = PartialState::present(
        "run was recovered from stale staging; preserved logs and artifacts are incomplete",
        vec![String::from("stage.up"), String::from("stage.test")],
    );
    let mut verdict = Verdict::new(
        &run,
        RunResult::Incomplete,
        fingerprint.mode_metadata.clone(),
        cleanup_report,
        partial_state,
    );
    let mut stale_error = StageError::new(
        ErrorCode::DaemonStateStale,
        Phase::Report,
        "run was interrupted before evidence was finalized; recovered as incomplete",
    );
    stale_error.details = serde_json::json!({"recovered_from": last_known_phase_value(staging)});
    verdict.errors = vec![stale_error];
    verdict.recovery = Some(recovery);
    verdict.rc = RunResult::Incomplete.exit_code();

    let capture_existing: Option<CaptureRecord> = fs::read_to_string(staging.join("capture.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<CaptureRecord>(&text).ok())
        .filter(|value| value.schema_version == EVIDENCE_SCHEMA_VERSION && value.run_id == run_id);
    let capture = capture_existing.unwrap_or_else(|| CaptureRecord::new(run_id, Vec::new()));
    let artifacts_existing: Option<ArtifactManifest> =
        fs::read_to_string(staging.join("artifacts/manifest.json"))
            .ok()
            .and_then(|text| serde_json::from_str::<ArtifactManifest>(&text).ok())
            .filter(|value| {
                value.schema_version == EVIDENCE_SCHEMA_VERSION && value.run_id == run_id
            });
    let artifacts = artifacts_existing.unwrap_or_else(|| ArtifactManifest::new(run_id, Vec::new()));

    ensure_dir(&staging.join("artifacts"))?;
    write_json_atomic(&staging.join("run.json"), &run)?;
    write_json_atomic(&staging.join("fingerprint.json"), &fingerprint)?;
    write_json_atomic(&staging.join("provenance.json"), &provenance)?;
    write_json_atomic(&staging.join("cleanup.json"), &cleanup)?;
    write_json_atomic(&staging.join("verdict.json"), &verdict)?;
    write_json_atomic(&staging.join("capture.json"), &capture)?;
    write_json_atomic(&staging.join("artifacts/manifest.json"), &artifacts)?;

    let events_path = staging.join("events.ndjson");
    let existing_events = fs::read_to_string(&events_path).unwrap_or_default();
    let mut valid_events = Vec::new();
    let mut events_valid = true;
    for line in existing_events.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<RunEvent>(line) {
            Ok(event)
                if event.schema_version == EVIDENCE_SCHEMA_VERSION
                    && event.run_id == run_id
                    && event.run_seq > valid_events.len() as u64 =>
            {
                valid_events.push(line.to_owned());
            }
            _ => {
                events_valid = false;
                break;
            }
        }
    }
    if !events_valid || valid_events.is_empty() {
        let mut event = RunEvent::new(
            run_id,
            &run.stage,
            mode,
            now_unix,
            "run.finalized",
            EventCategoryV2::Evidence,
            "stale staging recovered as incomplete",
        )
        .with_ok(false)
        .with_data(serde_json::json!({"result": "incomplete"}));
        event.run_seq = 1;
        event.event_id = format!("evt-{run_id}-1");
        let mut line = serde_json::to_string(&event)
            .map_err(|error| write_error(format!("serialize recovery event: {error}")))?;
        line.push('\n');
        write_atomic(&events_path, line.as_bytes())?;
    } else {
        let mut content = valid_events.join("\n");
        content.push('\n');
        write_atomic(&events_path, content.as_bytes())?;
    }

    let mode_marker = staging.join(".mode");
    if mode_marker.exists() {
        fs::remove_file(&mode_marker).map_err(|error| {
            recover_write_error(write_error(format!("remove staging mode marker: {error}")))
        })?;
    }
    let existing_integrity = staging.join("integrity.json");
    if existing_integrity.exists() {
        fs::remove_file(&existing_integrity).map_err(|error| {
            recover_write_error(write_error(format!(
                "remove previous staging integrity manifest: {error}"
            )))
        })?;
    }
    let integrity = compute_integrity(staging)?;
    write_json_atomic(&existing_integrity, &integrity)?;
    durable::tag(
        "evidence.recover_rename",
        DurableWriteClass::Authoritative,
        sync_bundle_files(staging),
    )?;
    durable::tag(
        "evidence.recover_rename",
        DurableWriteClass::Authoritative,
        fsync_dir(staging),
    )?;
    ensure_dir(&destination_dir)?;
    if let Err(error) = fs::rename(staging, &destination) {
        return Err(recover_write_error(write_error(format!(
            "publish recovered staging bundle: {error}"
        ))));
    }
    durable::observe("evidence.recover_rename", DurableWriteClass::Authoritative).map_err(
        |error| {
            recover_write_error(write_error(format!(
                "publish recovered staging bundle: {error}"
            )))
        },
    )?;
    mark_read_only_tree(&destination)?;
    durable::tag(
        "evidence.recover_rename",
        DurableWriteClass::Authoritative,
        fsync_dir(&destination_dir),
    )?;
    if let Some(parent) = destination_dir.parent() {
        durable::tag(
            "evidence.recover_rename",
            DurableWriteClass::Authoritative,
            fsync_dir(parent),
        )?;
    }
    if let Some(staging_parent) = staging.parent() {
        if staging_parent.exists() {
            durable::tag(
                "evidence.recover_rename",
                DurableWriteClass::Authoritative,
                fsync_dir(staging_parent),
            )?;
        }
    }
    Ok(Some(RecoveredStaging {
        run_id: run_id.to_owned(),
        mode,
        path: destination,
    }))
}

fn last_known_phase_value(staging: &Path) -> String {
    fs::read_to_string(staging.join("run.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<RunRecord>(&text).ok())
        .map(|run| run.state.as_str().to_owned())
        .unwrap_or_else(|| String::from("staging"))
}

pub fn recover_staging(
    evidence_root: &Path,
    now_unix: u64,
    stale_after_secs: u64,
    ensure_dir: &dyn Fn(&Path) -> Result<(), StageError>,
) -> Result<Vec<RecoveredStaging>, StageError> {
    let staging_root = evidence_root.join("staging");
    match fs::symlink_metadata(&staging_root) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(StageError::new(
                ErrorCode::HostIoError,
                Phase::Report,
                format!(
                    "refused evidence control path '{}': expected a real directory",
                    staging_root.display()
                ),
            )
            .with_details(serde_json::json!({"reason": "unsafe_control_path"})));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(write_error(format!("stat staging directory: {error}"))),
    }
    let entries = match fs::read_dir(&staging_root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(write_error(format!("read staging directory: {error}"))),
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    let mut recovered = Vec::new();
    for staging in dirs {
        let Some(name) = staging
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
        else {
            continue;
        };
        if let Some(item) = recover_one_staging(
            evidence_root,
            &staging,
            &name,
            now_unix,
            stale_after_secs,
            ensure_dir,
        )? {
            recovered.push(item);
        }
    }
    Ok(recovered)
}

/// Functions in this module that own durable writes and emit exactly one observation per write.
#[doc(hidden)]
pub const DURABLE_PRIMITIVES: &[&str] = &[
    "write_atomic_inner",
    "flush_events_inner",
    "seal_inner",
    "mark_read_only_tree_inner",
    "recover_one_staging_inner",
];
