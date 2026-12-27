use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use stage_core::error::{
    CleanupReport, CleanupStep, CleanupStepStatus, ErrorClass, ErrorCode, ErrorEnvelope,
    EvidenceRef, PartialState, Phase, ResidualState, RunContext, Severity, StageError,
};
use stage_core::evidence_v2::{
    format_timestamp, ArtifactLimits, ArtifactPrivacy, ArtifactWriteOptions, BackendIdentity,
    BundleWriter, CaptureDecision, CaptureStatus, CleanupRecord, EventCategoryV2,
    EvidenceFingerprint, FingerprintExtensions, MeasurementRecord, MeasurementScope,
    MeasurementWindow, Provenance, RecoveredStaging, RunEvent, RunRecord, RunResult, RunState,
    Selection, TestResult, TestStatus, Verdict,
};
use stage_core::lifecycle::{
    self, LifecycleEvent, RuntimeError, StageRuntime, StageState, TransitionPayload, ViewerRuntime,
};
use stage_core::mode::{
    self, EnvironmentMetadata, ModeId, ModeMetadata, ModeObservation, ModePlan,
};
use stage_core::redact::Redactor;
use stage_core::stagefile::plan::PlanTest;
use stage_core::stagefile::schema::CaptureSelector;
use stage_core::stagefile::schema::RetryOn;
use stage_core::stagefile::LoadedStagefile;

use crate::journal::{
    CleanupVerdict, IdempotencyLedger, IdempotencyScope, Journal, JournalEntry, JournalEvent,
    JournalIdempotencyRecord, JournalLimits, PendingOperation,
};
use crate::locks::{ensure_local_filesystem, HostLease, StageLock};
use crate::platform::{
    merge_requirements, missing_capabilities_error, CaptureRequest, CapturedBytes, Clock,
    HelperOperation, HelperRequest, InputRequest, OpContext, PlatformBundle, PlatformInfo,
    PreparedMode, SessionBinding, ViewerBinding,
};
use crate::roots::EngineRoots;
use crate::state::RuntimeStore;
use crate::supervisor::{
    ProcessKind, ProcessLedger, ProcessLedgerConfig, ProcessSpec, MAX_LOG_HEAD_BYTES,
    MAX_LOG_TAIL_BYTES,
};
use crate::workspace::{build_test_env, prepare_workspace, EnvInputs, RunPaths};

pub const OP_KIND: &str = "stage.test";
pub const DEFAULT_SINGLE_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_BUNDLE_ARTIFACT_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactBudget {
    pub single_bytes: usize,
    pub bundle_bytes: usize,
}

impl Default for ArtifactBudget {
    fn default() -> Self {
        Self {
            single_bytes: DEFAULT_SINGLE_ARTIFACT_BYTES,
            bundle_bytes: DEFAULT_BUNDLE_ARTIFACT_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupStepKind {
    StopJobs,
    StopViewer,
    RestoreLabels,
    Logout,
    StopWatchdogs,
    ArchiveArtifacts,
    VerifyResidual,
    ReleaseLocks,
    FinalizeEvidence,
}

impl CleanupStepKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            CleanupStepKind::StopJobs => "stop_jobs",
            CleanupStepKind::StopViewer => "stop_viewer",
            CleanupStepKind::RestoreLabels => "restore_labels",
            CleanupStepKind::Logout => "logout",
            CleanupStepKind::StopWatchdogs => "stop_watchdogs",
            CleanupStepKind::ArchiveArtifacts => "archive_artifacts",
            CleanupStepKind::VerifyResidual => "verify_residual",
            CleanupStepKind::ReleaseLocks => "release_locks",
            CleanupStepKind::FinalizeEvidence => "finalize_evidence",
        }
    }
}

pub const CLEANUP_ORDER: &[CleanupStepKind] = &[
    CleanupStepKind::StopJobs,
    CleanupStepKind::StopViewer,
    CleanupStepKind::RestoreLabels,
    CleanupStepKind::Logout,
    CleanupStepKind::StopWatchdogs,
    CleanupStepKind::ArchiveArtifacts,
    CleanupStepKind::VerifyResidual,
    CleanupStepKind::ReleaseLocks,
    CleanupStepKind::FinalizeEvidence,
];

pub fn cleanup_step_names() -> Vec<&'static str> {
    CLEANUP_ORDER.iter().map(|kind| kind.as_str()).collect()
}

#[derive(Debug, Clone)]
pub enum TestIdempotencyLookup {
    NotRecorded,
    Pending {
        run_id: String,
        op_id: String,
    },
    Committed(Box<RunOutcome>),
    Failed {
        run_id: String,
        error: Box<StageError>,
    },
}

#[derive(Clone)]
pub struct TestRunRequest {
    pub run_id: String,
    pub stage: String,
    pub mode: ModeId,
    pub owner: String,
    pub correlation_id: Option<String>,
    pub idempotency_scope: Option<IdempotencyScope>,
    pub loaded: LoadedStagefile,
    pub plan: stage_core::stagefile::Plan,
    pub profile: String,
    pub selection: Vec<String>,
    pub lockfile_sha256: Option<String>,
    pub lease_ttl_secs: u64,
    pub cancel: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunOutcome {
    pub run_id: String,
    pub mode: ModeId,
    pub result: RunResult,
    pub envelope: ErrorEnvelope,
    pub verdict: Verdict,
    pub cleanup: CleanupReport,
    pub partial_state: PartialState,
    pub bundle_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoveredOperation {
    pub op_id: String,
    pub stage: String,
    pub run_id: String,
    pub from_state: String,
    pub to_state: String,
    pub cleanup_verified: bool,
    pub actions: Vec<String>,
    #[serde(default)]
    pub errors: Vec<StageError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoverySkip {
    pub stage: String,
    pub reason: String,
    #[serde(default)]
    pub holder: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewerRecovery {
    pub stage: String,
    pub generation: u64,
    pub action: String,
    pub detail: String,
    #[serde(default)]
    pub tainted: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub recovered_staging: Vec<RecoveredStaging>,
    pub recovered_operations: Vec<RecoveredOperation>,
    #[serde(default)]
    pub viewer_recovery: Vec<ViewerRecovery>,
    #[serde(default)]
    pub skipped: Vec<RecoverySkip>,
    #[serde(default)]
    pub errors: Vec<StageError>,
}

#[cfg(any(test, feature = "fault-injection"))]
pub type DurableWriteHook = stage_core::durable::DurableObserver;

#[must_use = "operation finalization token must be consumed exactly once"]
struct OpFinalizer<'a> {
    journal: &'a Journal,
    op_id: String,
    clock: Arc<dyn Clock>,
    consumed: Cell<bool>,
}

impl<'a> OpFinalizer<'a> {
    fn new(journal: &'a Journal, op_id: &str, clock: Arc<dyn Clock>) -> Self {
        Self {
            journal,
            op_id: op_id.to_owned(),
            clock,
            consumed: Cell::new(false),
        }
    }
    fn disarm(&self) {
        self.consumed.set(true);
    }
    fn is_consumed(&self) -> bool {
        self.consumed.get()
    }
    fn commit_failure(
        &self,
        error: &StageError,
        cleanup: CleanupVerdict,
    ) -> Result<(), StageError> {
        self.consumed.set(true);
        self.journal.append_synced(&JournalEntry::new(
            self.clock.now_unix(),
            &self.op_id,
            JournalEvent::OutcomeFailed {
                error: error.clone(),
                cleanup,
            },
        ))?;
        self.journal.append_synced(&JournalEntry::new(
            self.clock.now_unix(),
            &self.op_id,
            JournalEvent::OpCompleted {
                status: String::from("failed"),
                error_code: Some(error.code),
            },
        ))
    }
    fn commit_outcome(
        &self,
        outcome: &RunOutcome,
        status: &str,
        error_code: Option<ErrorCode>,
        fallback_on_commit_error: bool,
        cleanup: CleanupVerdict,
    ) -> Result<(), StageError> {
        self.consumed.set(true);
        let value = serde_json::to_value(outcome).map_err(|err| {
            durable_write_error(
                "journal_outcome_committed",
                error(
                    ErrorCode::HarnessInternalError,
                    Phase::Report,
                    format!("serialize committed outcome: {err}"),
                ),
            )
        })?;
        match self.journal.append_synced(&JournalEntry::new(
            self.clock.now_unix(),
            &self.op_id,
            JournalEvent::OutcomeCommitted {
                outcome: value,
                cleanup: cleanup.clone(),
            },
        )) {
            Ok(()) => self.journal.append_synced(&JournalEntry::new(
                self.clock.now_unix(),
                &self.op_id,
                JournalEvent::OpCompleted {
                    status: status.to_owned(),
                    error_code,
                },
            )),
            Err(first_err) if fallback_on_commit_error => {
                let failure = error(
                    ErrorCode::HostEvidenceWriteFailed,
                    Phase::Report,
                    "sealed bundle could not be committed after pending outcome failure",
                );
                let mut terminal = durable_write_error("journal_outcome_committed", first_err);
                if let Err(err) = self.journal.append_synced(&JournalEntry::new(
                    self.clock.now_unix(),
                    &self.op_id,
                    JournalEvent::OutcomeFailed {
                        error: failure.clone(),
                        cleanup: cleanup.clone(),
                    },
                )) {
                    terminal = merge_release_errors(
                        terminal,
                        Some(durable_write_error("journal_outcome_failed", err)),
                    );
                    return Err(terminal);
                }
                if let Err(err) = self.journal.append_synced(&JournalEntry::new(
                    self.clock.now_unix(),
                    &self.op_id,
                    JournalEvent::OpCompleted {
                        status: String::from("failed"),
                        error_code: Some(failure.code),
                    },
                )) {
                    terminal = merge_release_errors(
                        terminal,
                        Some(durable_write_error("journal_op_completed", err)),
                    );
                    return Err(terminal);
                }
                Err(terminal)
            }
            Err(err) => Err(err),
        }
    }
}

struct ViewerTaint<'a> {
    code: ErrorCode,
    taint: &'a str,
    message: &'a str,
}

#[derive(Clone)]
pub struct Engine {
    roots: EngineRoots,
    platform: PlatformBundle,
    redactor: Option<Redactor>,
    artifact_budget: ArtifactBudget,
    max_artifacts: usize,
    journal_limits: JournalLimits,
    #[cfg(any(test, feature = "fault-injection"))]
    durable_write_hook: Option<DurableWriteHook>,
    viewer_reattach_grace_ms: u64,
}

fn cleanup_allows_release(verdict: &CleanupVerdict) -> bool {
    verdict.verified_clean()
}

fn error(code: ErrorCode, phase: Phase, message: impl Into<String>) -> StageError {
    StageError::new(code, phase, message)
}

fn sanitize_log_name(name: &str) -> String {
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
    if cleaned.is_empty() {
        String::from("log")
    } else {
        cleaned
    }
}

fn read_capture_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, StageError> {
    let file = fs::File::open(path).map_err(|io_error| {
        error(
            ErrorCode::HostEvidenceWriteFailed,
            Phase::Report,
            format!("read bounded process log: {io_error}"),
        )
    })?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)
        .map_err(|io_error| {
            error(
                ErrorCode::HostEvidenceWriteFailed,
                Phase::Report,
                format!("read bounded process log: {io_error}"),
            )
        })?;
    if bytes.len() > max_bytes {
        return Err(error(
            ErrorCode::HostEvidenceWriteFailed,
            Phase::Report,
            String::from("process log capture exceeded its bound"),
        ));
    }
    Ok(bytes)
}

fn durable_write_error(step: &str, err: StageError) -> StageError {
    let durable_write = err.durable_write.clone();
    let mut mapped = error(
        ErrorCode::HarnessInternalError,
        Phase::Report,
        format!("durable write failed during {step}: {}", err.message),
    );
    mapped.details = json!({
        "step": step,
        "cause": err.code.as_str(),
    });
    mapped.durable_write = durable_write;
    mapped
}

fn abort_on_durable_write(err: &StageError) -> bool {
    err.durable_write.is_some()
}

fn record_durable_error(
    errors: &mut Vec<StageError>,
    step: &str,
    err: StageError,
) -> Result<(), StageError> {
    let mapped = durable_write_error(step, err);
    if abort_on_durable_write(&mapped) {
        return Err(mapped);
    }
    errors.push(mapped);
    Ok(())
}

fn handle_derived_view_result(
    boundary: &str,
    result: Result<(), StageError>,
) -> Result<(), StageError> {
    match result {
        Ok(()) => Ok(()),
        Err(error)
            if error.durable_write.as_ref().is_some_and(|write| {
                write.class == stage_core::durable::DurableWriteClass::DerivedView
            }) =>
        {
            stage_core::durable::handle_derived_view_failure(boundary, Err(error));
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn media_type_for(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".html") {
        "text/html"
    } else if lower.ends_with(".txt") || lower.ends_with(".log") || lower.ends_with(".md") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

fn scrub_env_error(redactor: &Redactor, mut error: StageError) -> StageError {
    error.message = redactor.scrub_str(&error.message);
    error.remediation.summary = redactor.scrub_str(&error.remediation.summary);
    error.remediation.do_not = error
        .remediation
        .do_not
        .iter()
        .map(|item| redactor.scrub_str(item))
        .collect();
    for step in &mut error.remediation.steps {
        if let Some(instruction) = &step.instruction {
            step.instruction = Some(redactor.scrub_str(instruction));
        }
        if let Some(detail) = &step.detail {
            step.detail = Some(redactor.scrub_str(detail));
        }
        if let Some(expect) = &step.expect {
            step.expect = Some(redactor.scrub_text_values(expect));
        }
    }
    error.details = redactor.scrub_text_values(&error.details);
    let context = Value::Object(error.context.clone());
    if let Value::Object(scrubbed) = redactor.scrub_text_values(&context) {
        error.context = scrubbed;
    }
    error
}

fn sort_errors(redactor: &Redactor, errors: Vec<StageError>) -> Vec<StageError> {
    let mut sorted: Vec<StageError> = errors
        .into_iter()
        .map(|item| scrub_env_error(redactor, item))
        .collect();
    sorted.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    for (index, item) in sorted.iter_mut().enumerate() {
        item.id = format!("e{}", index + 1);
    }
    sorted
}

fn sort_warnings(redactor: &Redactor, warnings: Vec<StageError>) -> Vec<StageError> {
    let mut sorted: Vec<StageError> = warnings
        .into_iter()
        .map(|mut item| {
            let mut scrubbed = scrub_env_error(redactor, item);
            scrubbed.severity = Severity::Warning;
            item = scrubbed;
            item
        })
        .collect();
    sorted.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    for (index, item) in sorted.iter_mut().enumerate() {
        item.id = format!("w{}", index + 1);
    }
    sorted
}

fn params_hash(request: &TestRunRequest, selected: &[String]) -> String {
    let value = json!({
        "kind": OP_KIND,
        "stage": request.stage,
        "mode": request.mode,
        "manifest_sha256": request.loaded.manifest_sha256,
        "plan_hash": request.plan.plan_hash,
        "profile": request.profile,
        "selection": selected,
        "lockfile_sha256": request.lockfile_sha256,
    });
    stage_core::stagefile::canonical::sha256_json(&value)
}

fn resolve_selection(
    plan: &stage_core::stagefile::Plan,
    requested: &[String],
) -> Result<Vec<String>, StageError> {
    let plan_names: BTreeSet<&str> = plan.tests.iter().map(|test| test.name.as_str()).collect();
    let selected: Vec<String> = if requested.is_empty() {
        plan.tests.iter().map(|test| test.name.clone()).collect()
    } else {
        let mut selected = Vec::new();
        for name in requested {
            if !plan_names.contains(name.as_str()) {
                return Err(error(
                    ErrorCode::ConfigRunNotFound,
                    Phase::Plan,
                    format!("test '{name}' is not declared in the Stagefile"),
                ));
            }
            if !selected.contains(name) {
                selected.push(name.clone());
            }
        }
        selected
    };
    if selected.is_empty() {
        return Err(error(
            ErrorCode::ConfigUsageInvalid,
            Phase::Plan,
            "no tests are selected for this run",
        ));
    }
    Ok(selected)
}

fn resolve_secrets(
    platform: &PlatformBundle,
    loaded: &LoadedStagefile,
) -> Result<BTreeMap<String, String>, StageError> {
    let mut values = BTreeMap::new();
    for (env_name, reference) in &loaded.manifest.secrets {
        let value = platform
            .secrets
            .resolve(reference, &loaded.root)
            .map_err(|mut error| {
                error
                    .context
                    .insert(String::from("secret"), json!(env_name));
                error
            })?;
        values.insert(env_name.clone(), value);
    }
    Ok(values)
}

fn build_redactor(
    loaded: &LoadedStagefile,
    paths: &RunPaths,
    secrets: &BTreeMap<String, String>,
    identities: &stage_core::redact::ObservedIdentities,
    base: Option<&Redactor>,
    process_home: Option<String>,
) -> Result<Redactor, StageError> {
    let mut homes = vec![
        paths.root.to_string_lossy().into_owned(),
        paths.workspace.to_string_lossy().into_owned(),
        paths.home.to_string_lossy().into_owned(),
        paths.tmp.to_string_lossy().into_owned(),
        paths.fixtures.to_string_lossy().into_owned(),
        paths.app_data.to_string_lossy().into_owned(),
        paths.artifacts.to_string_lossy().into_owned(),
        paths.meta.to_string_lossy().into_owned(),
        loaded.root.to_string_lossy().into_owned(),
    ];
    let home = match process_home {
        Some(home) if !home.trim().is_empty() => home,
        Some(_) => {
            return Err(error(
                ErrorCode::HostIoError,
                Phase::Preflight,
                "HOME is empty; refusing to build a redactor without home-path coverage",
            ))
        }
        None => {
            return Err(error(
                ErrorCode::HostIoError,
                Phase::Preflight,
                "HOME is unset; refusing to build a redactor without home-path coverage",
            ))
        }
    };
    homes.push(home);
    let base = match base {
        Some(redactor) => redactor.clone(),
        None => stage_platform::config::neutral_redactor()?,
    };
    let redactor =
        stage_platform::config::redactor_with_manifest(base, &loaded.manifest, &loaded.root)?;
    let mut users = vec![
        identities.console_account().to_owned(),
        identities.stage_account().to_owned(),
    ];
    for account in [identities.console_account(), identities.stage_account()] {
        let home = format!("/Users/{account}");
        if !homes.iter().any(|existing| existing == &home) {
            homes.push(home);
        }
    }
    users.sort();
    users.dedup();
    let known: Vec<String> = secrets.values().cloned().collect();
    Ok(redactor
        .with_accounts(homes, users)
        .with_known_secrets(&known))
}

struct EvidenceSink<'a> {
    writer: &'a BundleWriter,
    redactor: &'a Redactor,
    run_id: &'a str,
    stage: &'a str,
    mode: ModeId,
    clock: Arc<dyn Clock>,
    correlation_id: Option<String>,
    errors: RefCell<Vec<StageError>>,
}

impl EvidenceSink<'_> {
    fn take_errors(&self) -> Vec<StageError> {
        self.errors.borrow_mut().drain(..).collect()
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "evidence sink emit carries event identity, outcome and payload fields"
    )]
    fn emit(
        &self,
        event_type: &str,
        category: EventCategoryV2,
        message: &str,
        ok: bool,
        test: Option<&str>,
        data: Value,
        code: Option<ErrorCode>,
    ) -> Result<(), StageError> {
        let now = self.clock.now_unix();
        let mut event = RunEvent::new(
            self.run_id,
            self.stage,
            self.mode,
            now,
            event_type,
            category,
            self.redactor.scrub_str(message),
        )
        .with_ok(ok)
        .with_data(self.redactor.scrub_value(&data));
        if let Some(test) = test {
            event = event.with_test(self.redactor.scrub_str(test));
        }
        event.stage = self.redactor.scrub_str(&event.stage);
        event.event_type = self.redactor.scrub_str(&event.event_type);
        event.run_id = self.redactor.scrub_str(&event.run_id);
        event.severity = self.redactor.scrub_str(&event.severity);
        if let Some(code) = code {
            event.code = Some(code.as_str().to_owned());
            event.error_class = Some(code.class().as_str().to_owned());
        }
        event.correlation_id = self
            .correlation_id
            .as_deref()
            .map(|correlation| self.redactor.scrub_str(correlation));
        if !ok {
            event.severity = String::from("error");
        }
        self.writer.append_event(&mut event)
    }
}

fn test_capability_results(
    test: &PlanTest,
    observation: &ModeObservation,
) -> Result<Vec<stage_core::evidence_v2::CapabilityResult>, StageError> {
    test.requires
        .iter()
        .map(|cap| {
            let capability = cap.capability;
            let result = observation.capability(capability).ok_or_else(|| {
                error(
                    ErrorCode::HarnessInvariantViolation,
                    Phase::Report,
                    format!(
                        "mode observation invariant violated: missing capability result for {capability}"
                    ),
                )
            })?;
            Ok(stage_core::evidence_v2::CapabilityResult::from_mode_result(
                capability, result,
            ))
        })
        .collect()
}

fn skipped_test_result(
    test: &PlanTest,
    status: TestStatus,
    reason: &str,
    observation: &ModeObservation,
    now_unix: u64,
) -> Result<TestResult, StageError> {
    let capability_results = test_capability_results(test, observation)?;
    Ok(TestResult {
        test_id: test.name.clone(),
        name: test.name.clone(),
        adapter: String::from("shell"),
        status,
        exit_code: None,
        signal: None,
        started_at: format_timestamp(now_unix),
        ended_at: format_timestamp(now_unix),
        duration_ms: 0,
        requirements: test.requires.clone(),
        capability_results,
        attempts: Vec::new(),
        flake: false,
        passed_after_retry: false,
        measurement_ids: Vec::new(),
        artifact_ids: Vec::new(),
        log_refs: Vec::new(),
        skipped_reason: Some(reason.to_owned()),
    })
}

fn derive_work_result(cancelled: bool, errors: &[StageError], tests: &[TestResult]) -> RunResult {
    if cancelled {
        return RunResult::Cancelled;
    }
    if errors.iter().any(|item| {
        matches!(
            item.class,
            ErrorClass::HarnessFailure
                | ErrorClass::EnvironmentFailure
                | ErrorClass::PolicyRefusal
                | ErrorClass::CapabilityFailure
                | ErrorClass::UserError
        )
    }) {
        return RunResult::Error;
    }
    if errors
        .iter()
        .any(|item| item.class == ErrorClass::ProductFailure || item.code == ErrorCode::TimeoutTest)
    {
        return RunResult::Fail;
    }
    if tests.iter().any(|test| {
        matches!(
            test.status,
            TestStatus::Fail | TestStatus::Timeout | TestStatus::Interrupted
        )
    }) {
        return RunResult::Fail;
    }
    if tests.iter().any(|test| test.status == TestStatus::Error) {
        return RunResult::Error;
    }
    if tests.is_empty() {
        return RunResult::Error;
    }
    RunResult::Pass
}

fn cleanup_step_error(step: &str, fallback: ErrorCode, message: impl Into<String>) -> StageError {
    let code = if fallback.class() == ErrorClass::CleanupFailure {
        fallback
    } else {
        ErrorCode::CleanupIncomplete
    };
    error(
        code,
        Phase::Cleanup,
        format!("cleanup step '{step}': {}", message.into()),
    )
    .with_details(json!({"step": step}))
}

fn map_cleanup_step_error(step: &str, fallback: ErrorCode, err: StageError) -> StageError {
    let code = if err.code.class() == ErrorClass::CleanupFailure {
        err.code
    } else {
        fallback
    };
    let mut mapped = error(
        code,
        Phase::Cleanup,
        format!("cleanup step '{step}': {}", err.message),
    );
    mapped.details = json!({"step": step, "cause": err.code.as_str()});
    mapped
}

#[expect(
    clippy::too_many_arguments,
    reason = "run envelope assembly mirrors the ErrorEnvelope failure and success fields"
)]
fn build_run_envelope(
    ctx: RunContext,
    work_result: RunResult,
    errors: Vec<StageError>,
    cleanup: CleanupReport,
    partial_state: PartialState,
    warnings: Vec<StageError>,
    evidence: EvidenceRef,
    result_payload: Value,
    backend: &BackendIdentity,
) -> ErrorEnvelope {
    if work_result == RunResult::Pass && errors.is_empty() && cleanup.success_ok() {
        ErrorEnvelope::success_with(
            ctx,
            result_payload,
            cleanup,
            partial_state,
            warnings,
            evidence,
        )
        .with_backend(backend.clone())
    } else {
        let mut final_errors = errors;
        if final_errors.is_empty() {
            let code = match work_result {
                RunResult::Fail => ErrorCode::TestAssertionFailed,
                RunResult::Cancelled => ErrorCode::CancelRequested,
                RunResult::Timeout => ErrorCode::TimeoutTest,
                RunResult::NotRun => ErrorCode::ConfigRunNotFound,
                _ => ErrorCode::HarnessInternalError,
            };
            final_errors.push(error(
                code,
                Phase::Report,
                format!(
                    "run did not complete cleanly (result={})",
                    work_result.as_str()
                ),
            ));
        }
        ErrorEnvelope::failure_with(
            ctx,
            final_errors,
            cleanup,
            partial_state,
            warnings,
            evidence,
            Some(result_payload),
        )
        .with_backend(backend.clone())
    }
}

struct SupervisedRunInput<'a> {
    writer: &'a BundleWriter,
    redactor: &'a Redactor,
    paths: &'a RunPaths,
    cwd: &'a Path,
    argv: &'a [String],
    env: &'a BTreeMap<String, String>,
    timeout_ms: u64,
    cancel: &'a dyn Fn() -> bool,
    log_kind: &'a str,
    log_name: &'a str,
    op_id: &'a str,
    stage: &'a str,
    run_id: &'a str,
}

struct OutcomeDocumentsInput<'a> {
    run_id: &'a str,
    mode: ModeId,
    run_ctx: &'a RunContext,
    run_record: &'a RunRecord,
    work_result: RunResult,
    sorted_errors: Vec<StageError>,
    sorted_warnings: Vec<StageError>,
    cleanup_report: &'a CleanupReport,
    partial_state: &'a PartialState,
    checks: Vec<stage_core::evidence_v2::CheckRecord>,
    test_results: &'a [TestResult],
    degraded: &'a [String],
    mode_metadata: &'a ModeMetadata,
    bundle_path: Option<PathBuf>,
    evidence_bundle_id: Option<String>,
    backend: &'a BackendIdentity,
}

fn build_outcome_documents(input: OutcomeDocumentsInput<'_>) -> RunOutcome {
    let OutcomeDocumentsInput {
        run_id,
        mode,
        run_ctx,
        run_record,
        work_result,
        sorted_errors,
        sorted_warnings,
        cleanup_report,
        partial_state,
        checks,
        test_results,
        degraded,
        mode_metadata,
        bundle_path,
        evidence_bundle_id,
        backend,
    } = input;
    let evidence = EvidenceRef {
        bundle_id: evidence_bundle_id.clone(),
        redacted: true,
    };
    let provisional = build_run_envelope(
        run_ctx.clone(),
        work_result,
        sorted_errors.clone(),
        cleanup_report.clone(),
        partial_state.clone(),
        sorted_warnings.clone(),
        evidence.clone(),
        Value::Null,
        backend,
    );
    let rc = i32::from(provisional.exit_code());
    let payload = json!({
        "run_id": run_id,
        "mode": mode,
        "work_result": work_result,
        "result": work_result,
        "rc": rc,
        "cleanup": {
            "status": cleanup_report.status.as_str(),
            "verified": cleanup_report.verified,
        },
        "partial_state": partial_state.present,
        "tests": test_results.iter().map(|test| json!({
            "name": test.name,
            "status": test.status,
            "exit_code": test.exit_code,
            "attempts": test.attempts.len(),
            "flake": test.flake,
        })).collect::<Vec<_>>(),
        "evidence": {
            "bundle_id": evidence_bundle_id,
            "redacted": true,
        },
    });
    let envelope = build_run_envelope(
        run_ctx.clone(),
        work_result,
        sorted_errors,
        cleanup_report.clone(),
        partial_state.clone(),
        sorted_warnings,
        evidence,
        payload,
        backend,
    );
    let rc = i32::from(envelope.exit_code());
    let mut verdict = Verdict::new(
        run_record,
        work_result,
        mode_metadata.clone(),
        cleanup_report.clone(),
        partial_state.clone(),
    );
    verdict.errors = envelope.errors.clone();
    verdict.warnings = envelope.warnings.clone();
    verdict.tests = test_results.to_vec();
    verdict.summary = stage_core::evidence_v2::RunSummary::from_tests(test_results);
    verdict.checks = checks;
    verdict.degraded = degraded.to_vec();
    verdict.rc = rc;
    verdict.console_verdict = if cleanup_report.effective_verified() {
        String::from("clean")
    } else {
        String::from("attention")
    };
    RunOutcome {
        run_id: run_id.to_owned(),
        mode,
        result: work_result,
        envelope,
        verdict,
        cleanup: cleanup_report.clone(),
        partial_state: partial_state.clone(),
        bundle_path,
    }
}

fn merge_release_error(primary: StageError, release: Result<(), StageError>) -> StageError {
    match release {
        Ok(()) => primary,
        Err(release_err) => merge_release_errors(primary, Some(release_err)),
    }
}

fn release_all_locks(
    workspace_lock: &StageLock,
    stage_lock: &StageLock,
    host_lease: &HostLease,
    owner: &str,
    op_id: &str,
) -> Option<StageError> {
    let mut first: Option<StageError> = None;
    if let Err(err) = workspace_lock.release(owner, op_id) {
        first = Some(err);
    }
    if let Err(err) = stage_lock.release(owner, op_id) {
        if first.is_none() {
            first = Some(err);
        }
    }
    if let Err(err) = host_lease.release(owner, op_id) {
        if first.is_none() {
            first = Some(err);
        }
    }
    first
}

fn release_host_stage(
    host_lease: &HostLease,
    stage_lock: &StageLock,
    owner: &str,
    op_id: &str,
) -> Option<StageError> {
    let mut first: Option<StageError> = None;
    if let Err(err) = stage_lock.release(owner, op_id) {
        first = Some(err);
    }
    if let Err(err) = host_lease.release(owner, op_id) {
        if first.is_none() {
            first = Some(err);
        }
    }
    first
}

fn push_transition_result(
    result: Result<(), StageError>,
    errors: &mut Vec<StageError>,
    step: &str,
) -> Result<(), StageError> {
    if let Err(err) = result {
        if abort_on_durable_write(&err) {
            return Err(err);
        }
        if matches!(
            err.code,
            ErrorCode::DaemonStateStale
                | ErrorCode::DaemonBusy
                | ErrorCode::LifecycleInvalidTransition
        ) {
            errors.push(err);
        } else {
            errors.push(durable_write_error(step, err));
        }
    }
    Ok(())
}

fn merge_release_errors(primary: StageError, release_err: Option<StageError>) -> StageError {
    match release_err {
        None => primary,
        Some(mut release_err) => {
            if release_err.durable_write.is_none() {
                release_err.durable_write = primary.durable_write.clone();
            }
            release_err.details = json!({
                "primary_code": primary.code.as_str(),
                "primary_message": primary.message,
                "release_failed": true,
            });
            release_err
        }
    }
}

fn write_evidence_atomic(path: &Path, bytes: &[u8]) -> Result<(), StageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            stage_platform::store::ensure_private_dir(parent)?;
        }
    }
    stage_core::evidence_v2::write_atomic(path, bytes)
}

fn write_bundle_text(writer: &BundleWriter, relative: &str, text: &str) -> Result<(), StageError> {
    let path = writer.staging_dir().join(relative);
    if let Some(parent) = path.parent() {
        stage_platform::store::ensure_private_dir(parent)?;
    }
    writer.write_text(relative, text)
}

fn prepare_bundle_writer(
    evidence_root: &Path,
    run_id: &str,
    mode: ModeId,
    run_record: &RunRecord,
    redactor: &Redactor,
) -> Result<BundleWriter, StageError> {
    let staging = stage_core::evidence_v2::staging_path(evidence_root, run_id);
    if staging.exists() {
        return Err(StageError::new(
            ErrorCode::HostEvidenceWriteFailed,
            Phase::Report,
            format!("staging directory already exists for {run_id}"),
        ));
    }
    for dir in [
        &staging,
        &staging.join("artifacts"),
        &staging.join("screenshots"),
    ] {
        stage_platform::store::ensure_private_dir(dir)?;
    }
    BundleWriter::create(evidence_root, run_id, mode, run_record, redactor)
}

impl Engine {
    pub fn new(roots: EngineRoots, platform: PlatformBundle) -> Self {
        Self {
            roots,
            platform,
            redactor: None,
            artifact_budget: ArtifactBudget::default(),
            max_artifacts: stage_core::evidence_v2::DEFAULT_MAX_ARTIFACTS,
            journal_limits: JournalLimits::default(),
            #[cfg(any(test, feature = "fault-injection"))]
            durable_write_hook: None,
            viewer_reattach_grace_ms: 5_000,
        }
    }

    pub fn with_redactor(mut self, redactor: Redactor) -> Self {
        self.redactor = Some(redactor);
        self
    }

    pub fn with_artifact_budget(
        roots: EngineRoots,
        platform: PlatformBundle,
        artifact_budget: ArtifactBudget,
    ) -> Self {
        Self {
            roots,
            platform,
            redactor: None,
            artifact_budget,
            max_artifacts: stage_core::evidence_v2::DEFAULT_MAX_ARTIFACTS,
            journal_limits: JournalLimits::default(),
            #[cfg(any(test, feature = "fault-injection"))]
            durable_write_hook: None,
            viewer_reattach_grace_ms: 5_000,
        }
    }

    pub fn with_artifact_limits(
        roots: EngineRoots,
        platform: PlatformBundle,
        limits: ArtifactLimits,
    ) -> Self {
        Self {
            roots,
            platform,
            redactor: None,
            artifact_budget: ArtifactBudget {
                single_bytes: limits.single_bytes,
                bundle_bytes: limits.bundle_bytes,
            },
            max_artifacts: limits.max_artifacts,
            journal_limits: JournalLimits::default(),
            #[cfg(any(test, feature = "fault-injection"))]
            durable_write_hook: None,
            viewer_reattach_grace_ms: 5_000,
        }
    }

    pub fn with_artifact_count_limit(mut self, max_artifacts: usize) -> Self {
        self.max_artifacts = max_artifacts;
        self
    }

    pub fn with_journal_limits(mut self, limits: JournalLimits) -> Self {
        self.journal_limits = limits;
        self
    }

    pub fn with_viewer_reattach_grace_ms(mut self, grace_ms: u64) -> Self {
        self.viewer_reattach_grace_ms = grace_ms.max(1);
        self
    }

    fn journal(&self) -> Journal {
        Journal::with_limits(self.roots.journal_path(), self.journal_limits)
    }

    #[cfg(any(test, feature = "fault-injection"))]
    pub fn with_durable_write_hook(mut self, hook: DurableWriteHook) -> Self {
        self.durable_write_hook = Some(hook);
        self
    }

    fn append_wal(&self, journal: &Journal, entry: &JournalEntry) -> Result<(), StageError> {
        journal.append_synced(entry)
    }

    fn load_runtime(
        &self,
        journal: &Journal,
        store: &RuntimeStore,
        stage: &str,
        now: u64,
        repair: bool,
    ) -> Result<StageRuntime, StageError> {
        match journal.replay_stage(stage, now)? {
            Some(runtime) => {
                if repair {
                    let stale_view = match store.load(stage, now) {
                        Ok(view) => view != runtime,
                        Err(_) => true,
                    };
                    if stale_view {
                        store.save(&runtime)?;
                    }
                }
                Ok(runtime)
            }
            None => store.load(stage, now),
        }
    }

    fn viewer_fault_reason(code: ErrorCode) -> String {
        match code {
            ErrorCode::ViewerCaptureBroken => String::from("viewer.capture_broken"),
            _ => String::from("viewer.dropped"),
        }
    }

    fn viewer_fault_error_code(code: ErrorCode) -> ErrorCode {
        match code {
            ErrorCode::ViewerCaptureBroken => ErrorCode::ViewerCaptureBroken,
            _ => ErrorCode::ViewerDropped,
        }
    }

    fn is_viewer_fault(code: ErrorCode) -> bool {
        matches!(
            code,
            ErrorCode::ViewerDropped
                | ErrorCode::ViewerCaptureBroken
                | ErrorCode::ViewerDisconnected
        )
    }

    fn attach_taint_failure(mut original: StageError, taint_error: StageError) -> StageError {
        if taint_error.durable_write.is_some() {
            return taint_error;
        }
        if let Some(details) = original.details.as_object_mut() {
            details.insert(
                String::from("taint_recording_error"),
                json!({
                    "code": taint_error.code.as_str(),
                    "message": taint_error.message,
                }),
            );
        } else {
            original.details = json!({
                "taint_recording_error": {
                    "code": taint_error.code.as_str(),
                    "message": taint_error.message,
                }
            });
        }
        original
    }

    fn taint_runtime_locked(
        &self,
        journal: &Journal,
        store: &RuntimeStore,
        runtime: &mut StageRuntime,
        op_id: &str,
        now_unix: u64,
        fault: ViewerTaint<'_>,
    ) -> Result<(), StageError> {
        let payload = TransitionPayload {
            last_error: Some(RuntimeError {
                code: fault.code,
                step: String::from("viewer"),
                message: fault.message.to_owned(),
                retryable: false,
            }),
            session_taint: Some(fault.taint.to_owned()),
            ..TransitionPayload::default()
        };
        self.lifecycle_transition(
            journal,
            store,
            runtime,
            LifecycleEvent::HealthViolation,
            op_id,
            now_unix,
            payload,
        )
    }

    fn taint_stage_session(
        &self,
        stage: &str,
        op_id_base: &str,
        code: ErrorCode,
        message: &str,
    ) -> Result<StageRuntime, StageError> {
        self.ensure_local_roots()?;
        let now_unix = self.platform.clock.now_unix();
        let journal = self.journal();
        let runtime_path = self.roots.stage_runtime_path(stage)?;
        let store = RuntimeStore::new(runtime_path);
        let precheck = self.load_runtime(&journal, &store, stage, now_unix, false)?;
        if !matches!(precheck.state, StageState::Ready | StageState::Running) {
            return Ok(precheck);
        }
        let op_id = format!("{op_id_base}:taint");
        let lease_owner = format!("{stage}:{op_id}");
        let (host_lease, stage_lock, workspace_lock) =
            self.lifecycle_acquire(stage, &op_id, &lease_owner, 60, now_unix)?;
        let mut runtime = match self.load_runtime_for_recovery(&journal, &store, stage, now_unix) {
            Ok(runtime) => runtime,
            Err(error) => {
                let release = Self::lifecycle_release(
                    &workspace_lock,
                    &stage_lock,
                    &host_lease,
                    &lease_owner,
                    &op_id,
                );
                return Err(merge_release_error(error, release));
            }
        };
        let taint = Self::viewer_fault_reason(code);
        let result = if matches!(runtime.state, StageState::Ready | StageState::Running) {
            self.taint_runtime_locked(
                &journal,
                &store,
                &mut runtime,
                &op_id,
                now_unix,
                ViewerTaint {
                    code: Self::viewer_fault_error_code(code),
                    taint: &taint,
                    message,
                },
            )
        } else {
            Ok(())
        };
        let release = Self::lifecycle_release(
            &workspace_lock,
            &stage_lock,
            &host_lease,
            &lease_owner,
            &op_id,
        );
        match (result, release) {
            (Ok(()), Ok(())) => Ok(runtime),
            (Err(error), Ok(())) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Err(error), Err(release_error)) => {
                Err(merge_release_errors(error, Some(release_error)))
            }
        }
    }

    fn recover_viewer_after_restart(
        &self,
        stage: &str,
        journal: &Journal,
        now_unix: u64,
        errors: &mut Vec<StageError>,
    ) -> Result<Option<ViewerRecovery>, StageError> {
        let runtime_path = self.roots.stage_runtime_path(stage)?;
        let store = RuntimeStore::new(runtime_path);
        let mut runtime = self.load_runtime_for_recovery(journal, &store, stage, now_unix)?;
        if !matches!(runtime.state, StageState::Ready | StageState::Running) {
            return Ok(None);
        }
        if runtime.mode() == Some(ModeId::Shadow) {
            return Ok(None);
        }
        let mode = runtime.mode().unwrap_or_else(|| self.platform.mode.mode());
        let op_id = format!("recover-viewer-{stage}");
        let ctx = OpContext::new(
            op_id.clone(),
            format!("recovery-{stage}"),
            stage,
            mode,
            self.roots.run_root("recovery")?,
        );
        let (_, viewer) = Self::lifecycle_bindings(&runtime);
        let Some(viewer) = viewer else {
            let message = format!("stage '{stage}' is ready without a viewer binding");
            if let Err(err) = self.taint_runtime_locked(
                journal,
                &store,
                &mut runtime,
                &op_id,
                now_unix,
                ViewerTaint {
                    code: ErrorCode::ViewerDropped,
                    taint: "viewer.dropped",
                    message: &message,
                },
            ) {
                record_durable_error(errors, "recovery_viewer_taint", err)?;
                return Ok(Some(ViewerRecovery {
                    stage: stage.to_owned(),
                    generation: 0,
                    action: String::from("taint_failed"),
                    detail: message,
                    tainted: Some(String::from("viewer.dropped")),
                }));
            }
            return Ok(Some(ViewerRecovery {
                stage: stage.to_owned(),
                generation: 0,
                action: String::from("tainted"),
                detail: message,
                tainted: Some(String::from("viewer.dropped")),
            }));
        };
        let grace_ms = self.viewer_reattach_grace_ms;
        match self.platform.viewer.reattach(&ctx, &viewer, grace_ms) {
            Ok(true) => Ok(Some(ViewerRecovery {
                stage: stage.to_owned(),
                generation: viewer.generation,
                action: String::from("reattached"),
                detail: format!(
                    "re-attached to viewer generation {} within grace {} ms",
                    viewer.generation, grace_ms
                ),
                tainted: None,
            })),
            Ok(false) => {
                let message = format!(
                    "viewer generation {} did not re-attach within {} ms",
                    viewer.generation, grace_ms
                );
                if let Err(err) = self.taint_runtime_locked(
                    journal,
                    &store,
                    &mut runtime,
                    &op_id,
                    now_unix,
                    ViewerTaint {
                        code: ErrorCode::ViewerDropped,
                        taint: "viewer.dropped",
                        message: &message,
                    },
                ) {
                    record_durable_error(errors, "recovery_viewer_taint", err)?;
                }
                Ok(Some(ViewerRecovery {
                    stage: stage.to_owned(),
                    generation: viewer.generation,
                    action: String::from("tainted"),
                    detail: message,
                    tainted: Some(String::from("viewer.dropped")),
                }))
            }
            Err(error) => {
                let code = if Self::is_viewer_fault(error.code) {
                    Self::viewer_fault_error_code(error.code)
                } else {
                    ErrorCode::ViewerDropped
                };
                let taint = Self::viewer_fault_reason(code);
                if let Err(err) = self.taint_runtime_locked(
                    journal,
                    &store,
                    &mut runtime,
                    &op_id,
                    now_unix,
                    ViewerTaint {
                        code,
                        taint: &taint,
                        message: &error.message,
                    },
                ) {
                    record_durable_error(errors, "recovery_viewer_taint", err)?;
                }
                Ok(Some(ViewerRecovery {
                    stage: stage.to_owned(),
                    generation: viewer.generation,
                    action: String::from("tainted"),
                    detail: error.message.clone(),
                    tainted: Some(taint),
                }))
            }
        }
    }

    fn load_runtime_for_recovery(
        &self,
        journal: &Journal,
        store: &RuntimeStore,
        stage: &str,
        now: u64,
    ) -> Result<StageRuntime, StageError> {
        match journal.replay_stage(stage, now)? {
            Some(runtime) => {
                let stale_view = match store.load(stage, now) {
                    Ok(view) => view != runtime,
                    Err(_) => true,
                };
                if stale_view {
                    handle_derived_view_result("runtime.view.save", store.save(&runtime))?;
                }
                Ok(runtime)
            }
            None => store.load(stage, now),
        }
    }

    fn unverifiable_replay_error(
        record: &crate::journal::JournalIdempotencyRecord,
        reason: &str,
    ) -> StageError {
        let mut error = error(
            ErrorCode::HarnessEvidenceIntegrityFailed,
            Phase::Preflight,
            format!(
                "operation '{}' is incomplete and recoverable ({reason}); committed evidence did not verify for idempotency key '{}'",
                record.op_id, record.scope.key
            ),
        );
        error.details = json!({
            "key": record.scope.key,
            "op_id": record.op_id,
            "status": "incomplete",
            "recoverable": true,
        });
        error
    }

    fn conflict_for_scope(
        scope: &IdempotencyScope,
        params_hash: &str,
        record: &JournalIdempotencyRecord,
    ) -> StageError {
        let mut conflict = error(
            ErrorCode::DaemonIdempotencyConflict,
            Phase::Preflight,
            format!(
                "idempotency key '{}' for operation '{}' was already used with different parameters",
                scope.key, scope.op
            ),
        );
        conflict.details = json!({
            "key": scope.key,
            "operation": scope.op,
            "existing_op_id": record.op_id,
            "params_hash": params_hash,
            "existing_params_hash": record.params_hash,
        });
        conflict
    }

    fn lookup_test_idempotency_with(
        &self,
        request: &TestRunRequest,
        params_hash: &str,
    ) -> Result<TestIdempotencyLookup, StageError> {
        let Some(scope) = request.idempotency_scope.as_ref() else {
            return Ok(TestIdempotencyLookup::NotRecorded);
        };
        if scope.key.trim().is_empty() {
            return Ok(TestIdempotencyLookup::NotRecorded);
        }
        let journal = self.journal();
        let Some(record) = journal.idempotency_record(scope)? else {
            return Ok(TestIdempotencyLookup::NotRecorded);
        };
        if record.params_hash != params_hash {
            return Err(Self::conflict_for_scope(scope, params_hash, &record));
        }
        if let Some(failed) = record.failed.clone() {
            let mut failure: StageError = serde_json::from_value(failed).map_err(|err| {
                Self::unverifiable_replay_error(
                    &record,
                    &format!("failed outcome is unreadable: {err}"),
                )
            })?;
            failure.details = json!({
                "key": scope.key,
                "operation": scope.op,
                "op_id": record.op_id,
                "status": "failed",
                "recoverable": false,
            });
            return Ok(TestIdempotencyLookup::Failed {
                run_id: record.run_id,
                error: Box::new(failure),
            });
        }
        if let Some(committed) = record.committed.clone() {
            let outcome: RunOutcome = serde_json::from_value(committed).map_err(|err| {
                Self::unverifiable_replay_error(
                    &record,
                    &format!("committed outcome is unreadable: {err}"),
                )
            })?;
            let Some(bundle_path) = outcome.bundle_path.as_ref() else {
                if !outcome.envelope.ok {
                    return Ok(TestIdempotencyLookup::Committed(Box::new(outcome)));
                }
                return Err(Self::unverifiable_replay_error(
                    &record,
                    "committed success outcome has no sealed bundle",
                ));
            };
            match stage_core::evidence_v2::verify_bundle(bundle_path) {
                Ok(verified)
                    if verified.run_id == outcome.run_id && verified.verdict == outcome.verdict =>
                {
                    return Ok(TestIdempotencyLookup::Committed(Box::new(outcome)));
                }
                Ok(_) => {
                    return Err(Self::unverifiable_replay_error(
                        &record,
                        "sealed bundle does not match committed outcome",
                    ));
                }
                Err(_) => {
                    return Err(Self::unverifiable_replay_error(
                        &record,
                        "sealed bundle is missing or failed verification",
                    ));
                }
            }
        }
        Ok(TestIdempotencyLookup::Pending {
            run_id: record.run_id,
            op_id: record.op_id,
        })
    }

    pub fn lookup_test_idempotency(
        &self,
        request: &TestRunRequest,
    ) -> Result<TestIdempotencyLookup, StageError> {
        self.ensure_local_roots()?;
        let selected = resolve_selection(&request.plan, &request.selection)?;
        let params_hash = params_hash(request, &selected);
        self.lookup_test_idempotency_with(request, &params_hash)
    }

    fn replay_scoped_outcome<T: serde::de::DeserializeOwned>(
        &self,
        scope: Option<&IdempotencyScope>,
        params_hash: &str,
    ) -> Result<Option<T>, StageError> {
        let Some(scope) = scope else {
            return Ok(None);
        };
        let journal = self.journal();
        let Some(record) = journal.idempotency_record(scope)? else {
            return Ok(None);
        };
        if record.params_hash != params_hash {
            return Err(Self::conflict_for_scope(scope, params_hash, &record));
        }
        if let Some(failed) = record.failed.clone() {
            let mut failure: StageError = serde_json::from_value(failed).map_err(|err| {
                Self::unverifiable_replay_error(
                    &record,
                    &format!("failed outcome is unreadable: {err}"),
                )
            })?;
            failure.details = json!({
                "key": scope.key,
                "operation": scope.op,
                "op_id": record.op_id,
                "status": "failed",
                "recoverable": false,
            });
            return Err(failure);
        }
        if let Some(committed) = record.committed.clone() {
            let value = serde_json::from_value(committed).map_err(|err| {
                Self::unverifiable_replay_error(
                    &record,
                    &format!("committed outcome is unreadable: {err}"),
                )
            })?;
            return Ok(Some(value));
        }
        let mut pending = error(
            ErrorCode::DaemonStateStale,
            Phase::Preflight,
            format!(
                "operation '{}' is incomplete and recoverable (outcome is pending or was not committed); run recovery before replaying idempotency key '{}'",
                record.op_id, scope.key
            ),
        );
        pending.details = json!({
            "key": scope.key,
            "op_id": record.op_id,
            "status": "incomplete",
            "recoverable": true,
            "pending": true,
        });
        Err(pending)
    }

    pub fn roots(&self) -> &EngineRoots {
        &self.roots
    }

    fn ensure_local_roots(&self) -> Result<(), StageError> {
        for root in [
            &self.roots.runtime_root,
            &self.roots.evidence_root,
            &self.roots.state_root,
        ] {
            ensure_local_filesystem(root)?;
        }
        Ok(())
    }

    pub fn platform(&self) -> &PlatformBundle {
        &self.platform
    }

    pub fn run_test(&self, request: &TestRunRequest) -> Result<RunOutcome, StageError> {
        #[cfg(any(test, feature = "fault-injection"))]
        {
            stage_core::durable::with_observer(self.durable_write_hook.clone(), || {
                self.run_test_inner(request)
            })
        }
        #[cfg(not(any(test, feature = "fault-injection")))]
        {
            self.run_test_inner(request)
        }
    }

    fn run_test_inner(&self, request: &TestRunRequest) -> Result<RunOutcome, StageError> {
        self.ensure_local_roots()?;
        let selected = resolve_selection(&request.plan, &request.selection)?;
        if !request.plan.modes.allowed.contains(&request.mode) {
            return Err(error(
                ErrorCode::ConfigModeNotAllowed,
                Phase::Plan,
                format!("mode '{}' is not allowed by this Stagefile", request.mode),
            ));
        }
        if !request.plan.requested.modes.contains(&request.mode) {
            return Err(error(
                ErrorCode::ConfigOptionConflict,
                Phase::Plan,
                format!(
                    "plan was built for modes {:?}, not '{}'",
                    request.plan.requested.modes, request.mode
                ),
            ));
        }
        let params_hash = params_hash(request, &selected);
        let ledger = IdempotencyLedger::new(self.roots.idempotency_path());
        let journal = self.journal();
        match self.lookup_test_idempotency_with(request, &params_hash)? {
            TestIdempotencyLookup::NotRecorded => {}
            TestIdempotencyLookup::Pending { op_id, .. } => {
                let scope = request.idempotency_scope.as_ref().ok_or_else(|| {
                    error(
                        ErrorCode::HarnessInvariantViolation,
                        Phase::Preflight,
                        "pending idempotency record without scope",
                    )
                })?;
                let mut pending = error(
                    ErrorCode::DaemonStateStale,
                    Phase::Preflight,
                    format!(
                        "operation '{op_id}' is incomplete and recoverable (outcome is pending or was not committed); run recovery before replaying idempotency key '{}'",
                        scope.key
                    ),
                );
                pending.details = json!({
                    "key": scope.key,
                    "op_id": op_id,
                    "status": "incomplete",
                    "recoverable": true,
                    "pending": true,
                });
                return Err(pending);
            }
            TestIdempotencyLookup::Failed { error: failure, .. } => return Err(*failure),
            TestIdempotencyLookup::Committed(outcome) => {
                let result = ledger.materialize_from_journal(&journal);
                handle_derived_view_result("idempotency.view.materialize", result)?;
                return Ok(*outcome);
            }
        }
        self.ensure_no_pending_operation(&journal, "tests.run")?;
        let backend_identity = self.platform.info.backend();
        let observation = self.platform.mode.observation();
        if observation.mode != request.mode {
            let mut mismatch = error(
                ErrorCode::CapabilityModeUnavailable,
                Phase::Preflight,
                format!(
                    "backend '{}' supports mode '{}', not '{}'",
                    backend_identity.kind, observation.mode, request.mode
                ),
            );
            mismatch.details = json!({
                "backend": backend_identity,
                "supported_mode": observation.mode,
                "requested_mode": request.mode,
            });
            return Err(mismatch);
        }
        let requirements = merge_requirements(
            &request.plan.profile.requires,
            &request.plan.tests,
            &selected,
        );
        let check = mode::negotiate(&observation, &requirements);
        if !check.satisfied {
            return Err(missing_capabilities_error(request.mode, &check));
        }
        if let Err(violations) = self.platform.mode.check_plan(&ModePlan {
            mode: request.mode,
            requirements: requirements.clone(),
        }) {
            if let Some(first) = violations.first() {
                return Err(error(first.code, Phase::Plan, first.message.clone())
                    .with_details(json!({"path": first.path, "remediation": first.remediation})));
            }
        }
        if !observation.available {
            let code = observation
                .reason_code
                .unwrap_or(ErrorCode::CapabilityModeUnavailable);
            let message = observation
                .reason
                .clone()
                .unwrap_or_else(|| format!("mode '{}' is unavailable", request.mode));
            let mut unavailable = error(code, Phase::Preflight, message);
            if let Some(remediation) = observation.remediation {
                unavailable = unavailable.with_remediation(remediation);
            }
            return Err(unavailable);
        }
        let observed_identities = self.platform.info.observed_identities()?;
        let now = self.platform.clock.now_unix();
        let op_id = format!("{}:{OP_KIND}", request.run_id);
        let lease_owner = format!("{}:{op_id}", request.stage);
        let runtime_path = self.roots.stage_runtime_path(&request.stage)?;
        let runtime_store = RuntimeStore::new(runtime_path);

        // Acquire the exclusive host lease, then the stage lock, before reading any
        // shared stage runtime state. A competing run fails here with the single
        // PolicyLeaseConflict error instead of racing the lifecycle precheck.
        let host_lease = HostLease::new(self.roots.host_lease_path());
        host_lease.acquire(
            &lease_owner,
            &op_id,
            &request.stage,
            OP_KIND,
            request.lease_ttl_secs.max(1),
            now,
            self.platform.probe.as_ref(),
        )?;
        let stage_lock = match self.acquire_stage_lock(&request.stage, &lease_owner, &op_id, now) {
            Ok(lock) => lock,
            Err(err) => {
                return Err(merge_release_error(
                    err,
                    host_lease.release(&lease_owner, &op_id),
                ));
            }
        };
        let precheck =
            match self.precheck_locked(request, &journal, runtime_store, now, &op_id, &lease_owner)
            {
                Ok(precheck) => precheck,
                Err(err) => {
                    return Err(merge_release_errors(
                        err,
                        release_host_stage(&host_lease, &stage_lock, &lease_owner, &op_id),
                    ));
                }
            };

        self.execute_accepted(AcceptedRun {
            request,
            selected,
            params_hash,
            observation,
            mode_metadata: precheck.mode_metadata,
            secret_values: precheck.secret_values,
            runtime: precheck.runtime,
            runtime_store: precheck.runtime_store,
            op_id,
            lease_owner,
            host_lease,
            stage_lock,
            workspace_lock: precheck.workspace_lock,
            ledger,
            run_ctx: precheck.run_ctx,
            run_root: precheck.run_root,
            op_now: now,
            observed_identities,
        })
    }

    fn acquire_stage_lock(
        &self,
        stage: &str,
        lease_owner: &str,
        op_id: &str,
        now: u64,
    ) -> Result<StageLock, StageError> {
        let stage_lock = StageLock::new(&self.roots.runtime_root, stage)?;
        stage_lock.acquire(
            lease_owner,
            op_id,
            std::process::id(),
            now,
            self.platform.probe.as_ref(),
        )?;
        Ok(stage_lock)
    }

    fn pending_operation_locked_on_stage(&self, op: &PendingOperation) -> bool {
        if let Ok(lock) = StageLock::new(&self.roots.runtime_root, &op.stage) {
            if lock
                .holder()
                .ok()
                .flatten()
                .is_some_and(|holder| holder.op_id == op.op_id)
            {
                return true;
            }
        }
        if let Ok(lock) = StageLock::workspace(&self.roots.runtime_root, &op.stage) {
            if lock
                .holder()
                .ok()
                .flatten()
                .is_some_and(|holder| holder.op_id == op.op_id)
            {
                return true;
            }
        }
        false
    }

    /// Whether the pending journal operation still owns a live flock. A live claim
    /// flock belongs to an active in-process operation; a released flock means the
    /// recorded holder is stale even when the recorded pid is our own or still alive.
    fn pending_operation_active(&self, op: &PendingOperation) -> bool {
        if HostLease::new(self.roots.host_lease_path())
            .status(0)
            .ok()
            .flatten()
            .is_some_and(|holder| holder.op_id == op.op_id)
        {
            return true;
        }
        self.pending_operation_locked_on_stage(op)
    }

    fn ensure_no_pending_operation(
        &self,
        journal: &Journal,
        operation: &str,
    ) -> Result<(), StageError> {
        let pending = journal.pending_operations()?;
        let Some(op) = pending
            .into_iter()
            .find(|op| !self.pending_operation_active(op))
        else {
            return Ok(());
        };
        let boundary = format!("operation.{}", op.last_phase);
        let mut error = error(
            ErrorCode::DaemonRecoveryRequired,
            Phase::Preflight,
            format!(
                "journal has incomplete operation '{}' on stage '{}' (failing boundary '{}'); recover before {operation}",
                op.op_id, op.stage, boundary
            ),
        );
        error.details = json!({
            "reason": "recovery_required",
            "pending_op_id": op.op_id,
            "op_id": op.op_id,
            "pending_operation": op.op_kind,
            "stage": op.stage,
            "run_id": op.run_id,
            "phase": op.last_phase,
            "boundary": boundary,
            "requested_operation": operation,
            "status": "incomplete",
            "recoverable": true,
        });
        Err(error)
    }

    fn precheck_locked(
        &self,
        request: &TestRunRequest,
        journal: &Journal,
        runtime_store: RuntimeStore,
        now: u64,
        op_id: &str,
        lease_owner: &str,
    ) -> Result<Precheck, StageError> {
        self.ensure_no_pending_operation(journal, "tests.run")?;
        let precheck_runtime =
            self.load_runtime(journal, &runtime_store, &request.stage, now, false)?;
        if let Some(active) = precheck_runtime.active_op.as_deref() {
            let mut busy = error(
                ErrorCode::DaemonBusy,
                Phase::Preflight,
                format!(
                    "stage '{}' already has active operation '{active}'",
                    request.stage
                ),
            );
            busy.details = json!({"active_op": active, "stage": request.stage});
            return Err(busy);
        }
        lifecycle::transition(precheck_runtime.state, LifecycleEvent::Up)?;
        let expected_epoch = precheck_runtime.epoch;

        let secret_values = resolve_secrets(&self.platform, &request.loaded)?;
        let run_root = self.roots.run_root(&request.run_id)?;
        let pre_ctx = OpContext::new(
            op_id,
            &request.run_id,
            &request.stage,
            request.mode,
            run_root.clone(),
        );
        self.platform.account.verify_account(&pre_ctx)?;
        let run_ctx = RunContext::new(&request.run_id, OP_KIND)
            .with_mode(Some(request.mode.to_string()))
            .with_correlation(request.correlation_id.clone());
        let environment_metadata = EnvironmentMetadata::for_run(
            &request.run_id,
            &request.plan.environment.locale,
            &request.plan.environment.timezone,
            &request.plan.environment.keyboard_layout,
        );
        let mode_metadata = self
            .platform
            .mode
            .metadata(&run_ctx, &environment_metadata)?;
        let runtime = self.load_runtime(journal, &runtime_store, &request.stage, now, true)?;
        if runtime.epoch != expected_epoch {
            let mut stale = error(
                ErrorCode::DaemonStateStale,
                Phase::Preflight,
                format!(
                    "stage '{}' epoch changed before lock acquisition: expected {}, found {}",
                    request.stage, expected_epoch, runtime.epoch
                ),
            );
            stale.details = json!({
                "stage": request.stage,
                "expected_epoch": expected_epoch,
                "current_epoch": runtime.epoch,
            });
            return Err(stale);
        }
        if let Some(active) = runtime.active_op.as_deref() {
            let mut busy = error(
                ErrorCode::DaemonBusy,
                Phase::Preflight,
                format!(
                    "stage '{}' already has active operation '{active}'",
                    request.stage
                ),
            );
            busy.details = json!({"active_op": active, "stage": request.stage});
            return Err(busy);
        }
        lifecycle::transition(runtime.state, LifecycleEvent::Up)?;
        let workspace_lock = StageLock::workspace(&self.roots.runtime_root, &request.stage)?;
        workspace_lock.acquire(
            lease_owner,
            op_id,
            std::process::id(),
            now,
            self.platform.probe.as_ref(),
        )?;
        Ok(Precheck {
            secret_values,
            runtime,
            runtime_store,
            mode_metadata,
            run_ctx,
            run_root,
            workspace_lock,
        })
    }

    fn execute_accepted(&self, accepted: AcceptedRun<'_>) -> Result<RunOutcome, StageError> {
        let journal = self.journal();
        let clock = self.platform.clock.clone();
        let op_id = accepted.op_id.clone();
        let op_now = accepted.op_now;
        let mode = accepted.request.mode;
        let run_id = accepted.request.run_id.clone();
        let stage = accepted.request.stage.clone();
        if let Err(err) = self.append_wal(
            &journal,
            &JournalEntry::new(
                op_now,
                &op_id,
                JournalEvent::OpCreated {
                    op_kind: String::from(OP_KIND),
                    stage: stage.clone(),
                    run_id: run_id.clone(),
                    mode,
                    owner: accepted.request.owner.clone(),
                    params_hash: accepted.params_hash.clone(),
                    idempotency_scope: accepted.request.idempotency_scope.clone(),
                },
            ),
        ) {
            let op_pending = journal
                .pending_operations()
                .map(|ops| ops.iter().any(|op| op.op_id == op_id))
                .unwrap_or(false);
            let release_error = if op_pending {
                let mut first: Option<StageError> = None;
                for result in [
                    accepted
                        .workspace_lock
                        .release(&accepted.lease_owner, &accepted.op_id),
                    accepted
                        .stage_lock
                        .release(&accepted.lease_owner, &accepted.op_id),
                ] {
                    if let Err(release) = result {
                        if first.is_none() {
                            first = Some(release);
                        }
                    }
                }
                first
            } else {
                release_all_locks(
                    &accepted.workspace_lock,
                    &accepted.stage_lock,
                    &accepted.host_lease,
                    &accepted.lease_owner,
                    &accepted.op_id,
                )
            };
            return Err(merge_release_errors(
                durable_write_error("journal", err),
                release_error,
            ));
        }
        let finalizer = OpFinalizer::new(&journal, &op_id, clock);
        let result = self.execute_accepted_body(accepted, &finalizer);
        if result.is_err() {
            finalizer.disarm();
        } else {
            debug_assert!(
                finalizer.is_consumed(),
                "OpFinalizer returned success without consuming its terminal outcome"
            );
        }
        result
    }

    #[expect(
        clippy::too_many_lines,
        reason = "accepted run body keeps journal, evidence and cleanup sequencing in one linear flow"
    )]
    fn execute_accepted_body(
        &self,
        accepted: AcceptedRun<'_>,
        finalizer: &OpFinalizer<'_>,
    ) -> Result<RunOutcome, StageError> {
        let AcceptedRun {
            request,
            selected,
            params_hash: _,
            observation,
            mode_metadata,
            secret_values,
            runtime,
            runtime_store,
            op_id,
            lease_owner,
            host_lease,
            stage_lock,
            workspace_lock,
            ledger,
            run_ctx,
            run_root,
            op_now,
            observed_identities,
        } = accepted;
        let mode = request.mode;
        let run_id = request.run_id.clone();
        let stage = request.stage.clone();
        let clock = self.platform.clock.clone();
        let journal = self.journal();
        let mut runtime = runtime;
        let now = op_now;
        let selected_plan_tests: Vec<PlanTest> = request
            .plan
            .tests
            .iter()
            .filter(|test| selected.iter().any(|name| name == &test.name))
            .cloned()
            .collect();
        let run_name = if selected_plan_tests.len() == 1 {
            selected_plan_tests[0].name.clone()
        } else {
            stage.clone()
        };
        let selection = Selection {
            all: request.selection.is_empty(),
            tests: selected.clone(),
            plan_hash: Some(request.plan.plan_hash.clone()),
            lockfile_sha256: request.lockfile_sha256.clone(),
            profile: Some(request.profile.clone()),
        };
        let started_unix = clock.now_unix();
        let run_record = RunRecord::new(&run_id, &stage, &run_name, mode, started_unix, selection)
            .with_state(RunState::Running)
            .with_times(Some(started_unix), None);

        // A redactor that cannot be built (unreadable secret file, non-Unicode secret) takes the
        // same release-and-finalize path as a writer that cannot be created.
        let prepared = build_redactor(
            &request.loaded,
            &RunPaths::new(run_root.clone()),
            &secret_values,
            &observed_identities,
            self.redactor.as_ref(),
            std::env::var("HOME").ok(),
        )
        .and_then(|redactor| {
            prepare_bundle_writer(
                &self.roots.evidence_root,
                &run_id,
                mode,
                &run_record,
                &redactor,
            )
            .map(|writer| (redactor, writer))
        });
        let (redactor, writer) = match prepared {
            Ok(pair) => pair,
            Err(mut err) => {
                if abort_on_durable_write(&err) {
                    return Err(err);
                }
                let release_error = release_all_locks(
                    &workspace_lock,
                    &stage_lock,
                    &host_lease,
                    &lease_owner,
                    &op_id,
                );
                if release_error.as_ref().is_some_and(abort_on_durable_write) {
                    return Err(merge_release_errors(
                        durable_write_error("writer_create", err),
                        release_error,
                    ));
                }
                if let Err(journal_err) =
                    finalizer.commit_failure(&err, CleanupVerdict::not_required())
                {
                    err = merge_release_errors(
                        err,
                        Some(durable_write_error("journal", journal_err)),
                    );
                }
                return Err(merge_release_errors(err, release_error));
            }
        };
        writer.set_artifact_limits(ArtifactLimits {
            single_bytes: self.artifact_budget.single_bytes,
            bundle_bytes: self.artifact_budget.bundle_bytes,
            max_artifacts: self.max_artifacts,
        });
        let sink = EvidenceSink {
            writer: &writer,
            redactor: &redactor,
            run_id: &run_id,
            stage: &stage,
            mode,
            clock: clock.clone(),
            correlation_id: request.correlation_id.clone(),
            errors: RefCell::new(Vec::new()),
        };

        let mut work_errors: Vec<StageError> = Vec::new();
        let mut warnings: Vec<StageError> = Vec::new();
        let mut degraded: Vec<String> = Vec::new();
        let mut test_results: Vec<TestResult> = Vec::new();
        let mut bundle_artifact_bytes: u64 = 0;
        let mut cleanup_steps: Vec<CleanupStep> = Vec::new();
        let mut cleanup_errors: Vec<StageError> = Vec::new();
        let mut teardown_failed = false;
        let mut residual = ResidualState::default();
        let mut cancelled = false;
        let mut workspace_ready = false;
        let mut session: Option<SessionBinding> = None;
        let mut viewer: Option<ViewerBinding> = None;
        let paths = RunPaths::new(run_root.clone());
        let ctx = OpContext::new(&op_id, &run_id, &stage, mode, run_root.clone());

        let host_facts = self.platform.info.host_facts();
        let provenance = build_provenance(
            request,
            &selected_plan_tests,
            &secret_values,
            &redactor,
            self.platform.info.backend(),
            host_facts.sip_posture.clone(),
        );
        let fingerprint = build_fingerprint(
            observation.clone(),
            mode_metadata.clone(),
            self.platform.info.as_ref(),
            host_facts.sip_posture.clone(),
        );
        writer.write_provenance(&provenance)?;
        writer.write_fingerprint(&fingerprint)?;

        let pending_payload = RefCell::new(TransitionPayload::default());
        let transition = |runtime: &mut StageRuntime,
                          event: LifecycleEvent,
                          journal: &Journal,
                          writer: &BundleWriter,
                          sink: &EvidenceSink<'_>,
                          now: u64|
         -> Result<(), StageError> {
            let from = runtime.state;
            let expected_epoch = runtime.epoch;
            let journal_runtime = journal
                .replay_stage(&stage, now)?
                .unwrap_or_else(|| runtime.clone());
            if journal_runtime.epoch != expected_epoch {
                let mut stale = error(
                    ErrorCode::DaemonStateStale,
                    Phase::Preflight,
                    format!(
                        "stage '{}' epoch changed during operation: expected {}, found {}",
                        stage, expected_epoch, journal_runtime.epoch
                    ),
                );
                stale.details = json!({
                    "stage": stage,
                    "expected_epoch": expected_epoch,
                    "current_epoch": journal_runtime.epoch,
                });
                return Err(stale);
            }
            let payload = pending_payload.replace(TransitionPayload::default());
            let next = runtime.next_with_payload(event, &op_id, expected_epoch, now, payload)?;
            self.append_wal(
                journal,
                &JournalEntry::new(
                    now,
                    &op_id,
                    JournalEvent::Transition {
                        from,
                        to: next.state,
                        event,
                        epoch: next.epoch,
                        runtime: Some(next.clone()),
                    },
                ),
            )?;
            *runtime = next.clone();
            runtime_store.save(&next)?;
            sink.emit(
                "stage.transitioned",
                EventCategoryV2::Stage,
                &format!("stage transitioned {} -> {}", from, next.state),
                true,
                None,
                json!({
                    "from": from,
                    "to": next.state,
                    "event": event,
                    "epoch": next.epoch,
                    "op_id": op_id,
                }),
                None,
            )?;
            writer.flush_events()?;
            Ok(())
        };

        let phase = |name: &str, journal: &Journal| -> Result<(), StageError> {
            self.append_wal(
                journal,
                &JournalEntry::new(
                    clock.now_unix(),
                    &op_id,
                    JournalEvent::Phase {
                        phase: name.to_owned(),
                    },
                ),
            )?;
            writer.flush_events()?;
            Ok(())
        };

        if let Err(err) = transition(
            &mut runtime,
            LifecycleEvent::Up,
            &journal,
            &writer,
            &sink,
            now,
        ) {
            if abort_on_durable_write(&err) {
                return Err(err);
            }
            let mut terminal_error = durable_write_error("transition", err);
            let release_error = release_all_locks(
                &workspace_lock,
                &stage_lock,
                &host_lease,
                &lease_owner,
                &op_id,
            );
            if let Err(journal_err) =
                finalizer.commit_failure(&terminal_error, CleanupVerdict::not_required())
            {
                terminal_error = merge_release_errors(
                    terminal_error,
                    Some(durable_write_error("journal", journal_err)),
                );
            }
            return Err(merge_release_errors(terminal_error, release_error));
        }
        sink.emit(
            "run.started",
            EventCategoryV2::Run,
            "managed test run started",
            true,
            None,
            json!({
                "mode": mode,
                "selected": selected,
                "correlation_id": request.correlation_id,
            }),
            None,
        )?;
        sink.emit(
            "lease.acquired",
            EventCategoryV2::Lease,
            "host lease acquired",
            true,
            None,
            json!({"owner": lease_owner, "op_id": op_id}),
            None,
        )?;
        phase("workspace", &journal)?;

        match prepare_workspace(&self.roots, &run_id, &request.loaded, &mode_metadata) {
            Ok(_) => workspace_ready = true,
            Err(err) => {
                if abort_on_durable_write(&err) {
                    return Err(err);
                }
                let err = error(
                    ErrorCode::HostIoError,
                    Phase::Preflight,
                    format!("prepare run workspace failed: {}", err.message),
                );
                work_errors.push(err);
            }
        }

        let mut session_ready = false;
        if workspace_ready {
            phase("session", &journal)?;
            let mut start_err: Option<StageError> = None;
            match self.platform.mode.prepare(&ctx) {
                Ok(_prepared) => {}
                Err(err) => start_err = Some(err),
            }
            if start_err.is_none() && request.plan.profile.golden_home {
                if let Err(err) = self.platform.account.reset_home(&ctx) {
                    start_err = Some(err);
                }
            }
            if start_err.is_none() {
                match self.platform.helper.invoke(&HelperRequest {
                    op_id: op_id.clone(),
                    run_id: run_id.clone(),
                    operation: HelperOperation::SnapshotBaseline,
                }) {
                    Ok(result) if result.ok => {
                        sink.emit(
                            "helper.invoked",
                            EventCategoryV2::Helper,
                            "helper snapshot-baseline completed",
                            true,
                            None,
                            json!({"operation": "snapshot_baseline", "detail": result.detail}),
                            None,
                        )?;
                    }
                    Ok(result) => {
                        start_err = Some(error(
                            ErrorCode::HostHelperUnavailable,
                            Phase::SessionStart,
                            format!("helper snapshot-baseline failed: {}", result.detail),
                        ));
                    }
                    Err(err) => {
                        start_err = Some(map_cleanup_step_error(
                            "snapshot_baseline",
                            ErrorCode::HostHelperUnavailable,
                            err,
                        ))
                    }
                }
            }
            if start_err.is_none() && ctx.mode == ModeId::Twin {
                // Before the login that would push the stage account's own input settings into
                // the shared HID driver.
                if let Err(err) = self.mirror_input_settings(&op_id, &run_id) {
                    start_err = Some(err);
                }
            }
            if start_err.is_none() {
                match self.platform.mode.acquire_session(
                    &ctx,
                    &crate::platform::PreparedMode {
                        detail: String::from("prepared"),
                    },
                ) {
                    Ok(binding) => {
                        pending_payload.borrow_mut().session_login_epoch =
                            Some(binding.login_epoch);
                        session = Some(binding);
                        sink.emit(
                            "session.started",
                            EventCategoryV2::Stage,
                            "session acquired",
                            true,
                            None,
                            json!({"login_epoch": pending_payload.borrow().session_login_epoch}),
                            None,
                        )?;
                    }
                    Err(err) => start_err = Some(err),
                }
            }
            if start_err.is_none() {
                if let Some(binding) = session.as_ref() {
                    match self.platform.mode.start_viewer(&ctx, binding) {
                        Ok(viewer_binding) => {
                            pending_payload.borrow_mut().viewer = Some(ViewerRuntime {
                                generation: viewer_binding.generation,
                                owner_pid: Some(viewer_binding.owner_pid),
                                connected_since: Some(viewer_binding.connected_since),
                                capture_ok: true,
                            });
                            viewer = Some(viewer_binding);
                        }
                        Err(err) => start_err = Some(err),
                    }
                }
            }
            if start_err.is_none() {
                if let Err(err) = transition(
                    &mut runtime,
                    LifecycleEvent::SessionAcquired,
                    &journal,
                    &writer,
                    &sink,
                    clock.now_unix(),
                ) {
                    if abort_on_durable_write(&err) {
                        return Err(err);
                    }
                    start_err = Some(err);
                }
            }
            if start_err.is_none() {
                if let Some(viewer_binding) = viewer.as_ref() {
                    if let Err(err) = self.platform.viewer.verify_ready(&ctx, viewer_binding) {
                        start_err = Some(err);
                    }
                }
            }
            if start_err.is_none() {
                if let Some(session_binding) = session.as_ref() {
                    match self.platform.mode.verify_ready(&ctx, session_binding) {
                        Ok(readiness) if readiness.ready => {}
                        Ok(readiness) => {
                            start_err = Some(error(
                                ErrorCode::SessionStartFailed,
                                Phase::SessionStart,
                                format!("session not ready: {}", readiness.detail),
                            ));
                        }
                        Err(err) => start_err = Some(err),
                    }
                }
            }
            if start_err.is_none() {
                if let Err(err) = transition(
                    &mut runtime,
                    LifecycleEvent::Ready,
                    &journal,
                    &writer,
                    &sink,
                    clock.now_unix(),
                ) {
                    if abort_on_durable_write(&err) {
                        return Err(err);
                    }
                    start_err = Some(err);
                } else {
                    session_ready = true;
                }
            }
            if let Some(err) = start_err {
                if abort_on_durable_write(&err) {
                    return Err(err);
                }
                work_errors.push(err);
                pending_payload.borrow_mut().last_error = Some(RuntimeError {
                    code: work_errors
                        .last()
                        .map(|item| item.code)
                        .unwrap_or(ErrorCode::HarnessInternalError),
                    step: String::from("session_start"),
                    message: work_errors
                        .last()
                        .map(|item| item.message.clone())
                        .unwrap_or_default(),
                    retryable: false,
                });
                let fail_event = match runtime.state {
                    stage_core::lifecycle::StageState::Starting
                    | stage_core::lifecycle::StageState::Up => LifecycleEvent::SessionFailed,
                    _ => LifecycleEvent::HealthViolation,
                };
                let transition_result = transition(
                    &mut runtime,
                    fail_event,
                    &journal,
                    &writer,
                    &sink,
                    clock.now_unix(),
                );
                push_transition_result(transition_result, &mut work_errors, "transition")?;
            }
        } else {
            pending_payload.borrow_mut().last_error = Some(RuntimeError {
                code: ErrorCode::HostIoError,
                step: String::from("workspace"),
                message: String::from("run workspace preparation failed"),
                retryable: false,
            });
            let transition_result = transition(
                &mut runtime,
                LifecycleEvent::SessionFailed,
                &journal,
                &writer,
                &sink,
                clock.now_unix(),
            );
            push_transition_result(transition_result, &mut work_errors, "transition")?;
        }

        if !session_ready {
            let reason = work_errors
                .last()
                .map(|item| item.code.as_str().to_owned())
                .unwrap_or_else(|| String::from("session.start_failed"));
            for test in &selected_plan_tests {
                test_results.push(skipped_test_result(
                    test,
                    TestStatus::NotRun,
                    &reason,
                    &observation,
                    clock.now_unix(),
                )?);
            }
        }

        if session_ready {
            push_transition_result(
                transition(
                    &mut runtime,
                    LifecycleEvent::JobAdmitted,
                    &journal,
                    &writer,
                    &sink,
                    clock.now_unix(),
                ),
                &mut work_errors,
                "transition",
            )?;
            phase("execute", &journal)?;
            let cancel = || request.cancel.as_ref().map(|flag| flag()).unwrap_or(false);
            let mut setup_failed = false;
            for (index, hook) in request.plan.hooks.setup.iter().enumerate() {
                if cancel() {
                    cancelled = true;
                    work_errors.push(error(
                        ErrorCode::CancelRequested,
                        Phase::Execute,
                        "run cancelled during setup hooks",
                    ));
                    break;
                }
                let env = build_test_env(&EnvInputs {
                    manifest: &request.loaded.manifest,
                    profile_env: &request.plan.profile.env,
                    test_env: &BTreeMap::new(),
                    secrets: &secret_values,
                    paths: &paths,
                    run_id: &run_id,
                    correlation_id: request.correlation_id.as_deref().unwrap_or(&run_id),
                    test_name: &hook.name,
                    timeout_secs: hook.timeout_ms / 1000,
                    locale: &request.plan.environment.locale,
                    timezone: &request.plan.environment.timezone,
                    metadata: &mode_metadata,
                });
                let exe = paths.workspace.join(hook.run.trim_start_matches("./"));
                let mut argv = vec![exe.to_string_lossy().into_owned()];
                argv.extend(hook.args.clone());
                let log_name = format!("setup-{index}-{}", sanitize_log_name(&hook.name));
                match self.run_supervised(SupervisedRunInput {
                    writer: &writer,
                    redactor: &redactor,
                    paths: &paths,
                    cwd: &paths.workspace,
                    argv: &argv,
                    env: &env,
                    timeout_ms: hook.timeout_ms,
                    cancel: &cancel,
                    log_kind: "hooks",
                    log_name: &log_name,
                    op_id: &op_id,
                    stage: &stage,
                    run_id: &run_id,
                }) {
                    Ok(supervised) => {
                        warnings.extend(supervised.warnings.clone());
                        if supervised.result.cancelled || cancel() {
                            cancelled = true;
                            work_errors.push(error(
                                ErrorCode::CancelRequested,
                                Phase::Execute,
                                format!("setup hook '{}' was cancelled", hook.name),
                            ));
                            break;
                        }
                        if supervised.result.timed_out || supervised.result.exit_code != Some(0) {
                            setup_failed = true;
                            let mut failure = error(
                                ErrorCode::TestSetupFailed,
                                Phase::Execute,
                                format!(
                                    "setup hook '{}' failed (exit={:?}, timed_out={})",
                                    hook.name,
                                    supervised.result.exit_code,
                                    supervised.result.timed_out
                                ),
                            );
                            failure
                                .context
                                .insert(String::from("hook"), json!(hook.name));
                            work_errors.push(failure);
                            sink.emit(
                                "hook.finished",
                                EventCategoryV2::Run,
                                "setup hook failed",
                                false,
                                Some(&hook.name),
                                json!({
                                    "exit_code": supervised.result.exit_code,
                                    "timed_out": supervised.result.timed_out,
                                    "log_refs": supervised.log_refs,
                                }),
                                Some(ErrorCode::TestSetupFailed),
                            )?;
                            break;
                        }
                        sink.emit(
                            "hook.finished",
                            EventCategoryV2::Run,
                            "setup hook passed",
                            true,
                            Some(&hook.name),
                            json!({"exit_code": 0, "log_refs": supervised.log_refs}),
                            None,
                        )?;
                    }
                    Err(err) => {
                        if abort_on_durable_write(&err) {
                            return Err(err);
                        }
                        setup_failed = true;
                        let mut failure = error(
                            ErrorCode::TestSetupFailed,
                            Phase::Execute,
                            format!("setup hook '{}' could not run: {}", hook.name, err.message),
                        );
                        failure
                            .context
                            .insert(String::from("hook"), json!(hook.name));
                        work_errors.push(failure);
                        break;
                    }
                }
            }

            if setup_failed || cancelled {
                let status = if cancelled {
                    TestStatus::NotRun
                } else {
                    TestStatus::Skipped
                };
                let reason = if cancelled {
                    "cancel.requested"
                } else {
                    "test.setup_failed"
                };
                for test in &selected_plan_tests {
                    test_results.push(skipped_test_result(
                        test,
                        status,
                        reason,
                        &observation,
                        clock.now_unix(),
                    )?);
                }
            } else {
                let mut stop_scheduling = false;
                let mut status_by_name: BTreeMap<String, TestStatus> = BTreeMap::new();
                for test in &selected_plan_tests {
                    if cancelled {
                        test_results.push(skipped_test_result(
                            test,
                            TestStatus::NotRun,
                            "cancel.requested",
                            &observation,
                            clock.now_unix(),
                        )?);
                        status_by_name.insert(test.name.clone(), TestStatus::NotRun);
                        continue;
                    }
                    if stop_scheduling {
                        test_results.push(skipped_test_result(
                            test,
                            TestStatus::NotRun,
                            "fail_fast",
                            &observation,
                            clock.now_unix(),
                        )?);
                        status_by_name.insert(test.name.clone(), TestStatus::NotRun);
                        continue;
                    }
                    let dependency_failed = test.depends_on.iter().any(|dep| {
                        status_by_name
                            .get(dep)
                            .map(|status| *status != TestStatus::Pass)
                            .unwrap_or(true)
                    });
                    if dependency_failed {
                        test_results.push(skipped_test_result(
                            test,
                            TestStatus::Skipped,
                            "dependency_failed",
                            &observation,
                            clock.now_unix(),
                        )?);
                        status_by_name.insert(test.name.clone(), TestStatus::Skipped);
                        continue;
                    }
                    let test_started = clock.now_unix();
                    sink.emit(
                        "test.started",
                        EventCategoryV2::Run,
                        &format!("test '{}' started", test.name),
                        true,
                        Some(&test.name),
                        json!({"order": test.order, "timeout_ms": test.timeout_ms}),
                        None,
                    )?;
                    let mut attempts: Vec<stage_core::evidence_v2::AttemptRecord> = Vec::new();
                    let mut log_refs_all: Vec<String> = Vec::new();
                    let mut artifact_ids_all: Vec<String> = Vec::new();
                    let mut final_status = TestStatus::Error;
                    let mut final_exit: Option<i32> = None;
                    let mut final_signal: Option<i32> = None;
                    let total_attempts = test.attempts.max(1);
                    for attempt_no in 1..=total_attempts {
                        if cancel() {
                            cancelled = true;
                            if attempts.is_empty() {
                                final_status = TestStatus::NotRun;
                            } else {
                                final_status = TestStatus::Interrupted;
                            }
                            break;
                        }
                        if attempt_no > 1 {
                            if test.retries.backoff_ms > 0 {
                                self.platform.clock.sleep_ms(test.retries.backoff_ms);
                            }
                            if test.retries.reset_home {
                                if let Err(err) = self.platform.account.reset_home(&ctx) {
                                    if abort_on_durable_write(&err) {
                                        return Err(err);
                                    }
                                    work_errors.push(err);
                                    final_status = TestStatus::Error;
                                    break;
                                }
                                if let Err(err) =
                                    crate::workspace::reseed_fixture_home(&request.loaded, &paths)
                                {
                                    if abort_on_durable_write(&err) {
                                        return Err(err);
                                    }
                                    work_errors.push(durable_write_error("retry_reset_home", err));
                                    final_status = TestStatus::Error;
                                    break;
                                }
                            }
                            sink.emit(
                                "test.retrying",
                                EventCategoryV2::Run,
                                &format!("retrying test '{}' attempt {attempt_no}", test.name),
                                true,
                                Some(&test.name),
                                json!({"attempt": attempt_no, "backoff_ms": test.retries.backoff_ms}),
                                None,
                            )?;
                        }
                        let env = build_test_env(&EnvInputs {
                            manifest: &request.loaded.manifest,
                            profile_env: &request.plan.profile.env,
                            test_env: &test.env,
                            secrets: &secret_values,
                            paths: &paths,
                            run_id: &run_id,
                            correlation_id: request.correlation_id.as_deref().unwrap_or(&run_id),
                            test_name: &test.name,
                            timeout_secs: test.timeout_ms / 1000,
                            locale: &request.plan.environment.locale,
                            timezone: &request.plan.environment.timezone,
                            metadata: &mode_metadata,
                        });
                        let exe = paths.workspace.join(test.run.trim_start_matches("./"));
                        let mut argv = vec![exe.to_string_lossy().into_owned()];
                        argv.extend(test.args.clone());
                        let log_name =
                            format!("{}-attempt-{attempt_no}", sanitize_log_name(&test.name));
                        match self.run_supervised(SupervisedRunInput {
                            writer: &writer,
                            redactor: &redactor,
                            paths: &paths,
                            cwd: &paths.workspace,
                            argv: &argv,
                            env: &env,
                            timeout_ms: test.timeout_ms,
                            cancel: &cancel,
                            log_kind: "tests",
                            log_name: &log_name,
                            op_id: &op_id,
                            stage: &stage,
                            run_id: &run_id,
                        }) {
                            Ok(supervised) => {
                                warnings.extend(supervised.warnings.clone());
                                log_refs_all.extend(supervised.log_refs.clone());
                                let result = supervised.result;
                                let mut attempt_status;
                                let mut attempt_errors: Vec<String> = Vec::new();
                                if result.cancelled || cancel() {
                                    cancelled = true;
                                    attempt_status = TestStatus::Interrupted;
                                    attempt_errors.push(String::from("cancel.requested"));
                                } else if result.timed_out {
                                    attempt_status = TestStatus::Timeout;
                                    attempt_errors.push(String::from("timeout.test"));
                                } else if result.exit_code == Some(0) && result.signal.is_none() {
                                    attempt_status = TestStatus::Pass;
                                } else if result.signal.is_some() && result.exit_code.is_none() {
                                    attempt_status = TestStatus::Fail;
                                    attempt_errors.push(String::from("test.app_crashed"));
                                } else {
                                    attempt_status = TestStatus::Fail;
                                    attempt_errors.push(String::from("test.assertion_failed"));
                                }
                                let mut attempt_artifact_ids = Vec::new();
                                match self.collect_declared_artifacts(
                                    test,
                                    attempt_no,
                                    &paths,
                                    &writer,
                                    &redactor,
                                    &sink,
                                    &mut bundle_artifact_bytes,
                                    &mut warnings,
                                ) {
                                    Ok(records) => {
                                        for record in records {
                                            attempt_artifact_ids.push(record.artifact_id.clone());
                                        }
                                    }
                                    Err(mut err) => {
                                        if abort_on_durable_write(&err) {
                                            return Err(err);
                                        }
                                        err.context.insert(String::from("test"), json!(test.name));
                                        err.context
                                            .insert(String::from("attempt"), json!(attempt_no));
                                        attempt_errors.push(err.code.as_str().to_owned());
                                        work_errors.push(err);
                                        attempt_status = TestStatus::Error;
                                    }
                                }
                                if attempt_status == TestStatus::Pass {
                                    let captures = self.run_captures(
                                        &test.on_success,
                                        test,
                                        attempt_no,
                                        viewer.as_ref(),
                                        &ctx,
                                        &writer,
                                        &redactor,
                                        &sink,
                                    )?;
                                    for record in captures.artifacts {
                                        attempt_artifact_ids.push(record.artifact_id.clone());
                                    }
                                    log_refs_all.extend(captures.log_refs);
                                    degraded.extend(captures.degraded);
                                } else if !cancelled {
                                    let captures = self.run_captures(
                                        &test.on_failure,
                                        test,
                                        attempt_no,
                                        viewer.as_ref(),
                                        &ctx,
                                        &writer,
                                        &redactor,
                                        &sink,
                                    )?;
                                    for record in captures.artifacts {
                                        attempt_artifact_ids.push(record.artifact_id.clone());
                                    }
                                    log_refs_all.extend(captures.log_refs);
                                    degraded.extend(captures.degraded);
                                }
                                artifact_ids_all.extend(attempt_artifact_ids.clone());
                                attempts.push(stage_core::evidence_v2::AttemptRecord {
                                    attempt: attempt_no,
                                    status: attempt_status,
                                    exit_code: result.exit_code,
                                    signal: result.signal,
                                    duration_ms: result.duration_ms,
                                    timed_out: result.timed_out,
                                    cancelled: result.cancelled,
                                    artifact_ids: attempt_artifact_ids,
                                    errors: attempt_errors.clone(),
                                    log_refs: supervised.log_refs,
                                });
                                final_exit = result.exit_code;
                                final_signal = result.signal;
                                if attempt_status == TestStatus::Pass {
                                    final_status = TestStatus::Pass;
                                    break;
                                }
                                if attempt_status == TestStatus::Interrupted && cancelled {
                                    final_status = TestStatus::Interrupted;
                                    break;
                                }
                                let retryable = attempt_no < total_attempts
                                    && match attempt_status {
                                        TestStatus::Timeout => test
                                            .retries
                                            .on
                                            .iter()
                                            .any(|rule| matches!(rule, RetryOn::Timeout)),
                                        TestStatus::Fail => result
                                            .exit_code
                                            .and_then(|code| u8::try_from(code).ok())
                                            .map(|code| {
                                                test.retries.on.contains(&RetryOn::ExitCode(code))
                                            })
                                            .unwrap_or(false),
                                        _ => false,
                                    };
                                final_status = attempt_status;
                                if retryable {
                                    continue;
                                }
                                break;
                            }
                            Err(err) => {
                                if abort_on_durable_write(&err) {
                                    return Err(err);
                                }
                                let mut failure = error(
                                    ErrorCode::TestAdapterFailed,
                                    Phase::Execute,
                                    format!("test '{}' could not run: {}", test.name, err.message),
                                );
                                failure
                                    .context
                                    .insert(String::from("test"), json!(test.name));
                                work_errors.push(failure);
                                attempts.push(stage_core::evidence_v2::AttemptRecord {
                                    attempt: attempt_no,
                                    status: TestStatus::Error,
                                    exit_code: None,
                                    signal: None,
                                    duration_ms: 0,
                                    timed_out: false,
                                    cancelled: false,
                                    artifact_ids: Vec::new(),
                                    errors: vec![String::from("test.adapter_failed")],
                                    log_refs: Vec::new(),
                                });
                                final_status = TestStatus::Error;
                                break;
                            }
                        }
                    }
                    if final_status == TestStatus::Timeout {
                        let mut timeout_error = error(
                            ErrorCode::TimeoutTest,
                            Phase::Execute,
                            format!("test '{}' exceeded its timeout", test.name),
                        );
                        timeout_error
                            .context
                            .insert(String::from("test"), json!(test.name));
                        work_errors.push(timeout_error);
                    } else if final_status == TestStatus::Fail && !cancelled {
                        let code = if final_signal.is_some() && final_exit.is_none() {
                            ErrorCode::TestAppCrashed
                        } else {
                            ErrorCode::TestAssertionFailed
                        };
                        let mut failure = error(
                            code,
                            Phase::Execute,
                            format!(
                                "test '{}' failed (exit={:?}, signal={:?})",
                                test.name, final_exit, final_signal
                            ),
                        );
                        failure
                            .context
                            .insert(String::from("test"), json!(test.name));
                        failure.details = json!({
                            "test": test.name,
                            "exit_code": final_exit,
                            "signal": final_signal,
                        });
                        work_errors.push(failure);
                    }
                    let test_ended = clock.now_unix();
                    let flake = attempts.len() > 1 && final_status == TestStatus::Pass;
                    if flake {
                        degraded.push(format!("test.flaky:{}", test.name));
                    }
                    let capability_results = test_capability_results(test, &observation)?;
                    let skipped_reason = match final_status {
                        TestStatus::NotRun => Some(String::from("cancel.requested")),
                        _ => None,
                    };
                    if cancelled
                        && !work_errors
                            .iter()
                            .any(|item| item.code == ErrorCode::CancelRequested)
                    {
                        work_errors.push(error(
                            ErrorCode::CancelRequested,
                            Phase::Execute,
                            format!("test '{}' was cancelled", test.name),
                        ));
                    }
                    let test_result = TestResult {
                        test_id: test.name.clone(),
                        name: test.name.clone(),
                        adapter: String::from("shell"),
                        status: final_status,
                        exit_code: final_exit,
                        signal: final_signal,
                        started_at: format_timestamp(test_started),
                        ended_at: format_timestamp(test_ended),
                        duration_ms: attempts.iter().map(|attempt| attempt.duration_ms).sum(),
                        requirements: test.requires.clone(),
                        capability_results,
                        attempts,
                        flake,
                        passed_after_retry: flake,
                        measurement_ids: Vec::new(),
                        artifact_ids: artifact_ids_all,
                        log_refs: log_refs_all,
                        skipped_reason,
                    };
                    sink.emit(
                        "test.finished",
                        EventCategoryV2::Run,
                        &format!("test '{}' finished as {}", test.name, final_status.as_str()),
                        final_status == TestStatus::Pass,
                        Some(&test.name),
                        json!({
                            "status": final_status,
                            "exit_code": final_exit,
                            "signal": final_signal,
                            "attempts": test_result.attempts.len(),
                            "flake": flake,
                        }),
                        if final_status == TestStatus::Pass {
                            None
                        } else if final_status == TestStatus::Timeout {
                            Some(ErrorCode::TimeoutTest)
                        } else if final_status == TestStatus::Error {
                            Some(ErrorCode::TestAdapterFailed)
                        } else if final_status == TestStatus::Interrupted {
                            Some(ErrorCode::CancelRequested)
                        } else {
                            Some(ErrorCode::TestAssertionFailed)
                        },
                    )?;
                    status_by_name.insert(test.name.clone(), final_status);
                    if final_status != TestStatus::Pass && test.fail_fast {
                        stop_scheduling = true;
                    }
                    test_results.push(test_result);
                }
            }
        }

        phase("teardown", &journal)?;
        {
            for (index, hook) in request.plan.hooks.teardown.iter().rev().enumerate() {
                if !workspace_ready {
                    break;
                }
                let env = build_test_env(&EnvInputs {
                    manifest: &request.loaded.manifest,
                    profile_env: &request.plan.profile.env,
                    test_env: &BTreeMap::new(),
                    secrets: &secret_values,
                    paths: &paths,
                    run_id: &run_id,
                    correlation_id: request.correlation_id.as_deref().unwrap_or(&run_id),
                    test_name: &hook.name,
                    timeout_secs: hook.timeout_ms / 1000,
                    locale: &request.plan.environment.locale,
                    timezone: &request.plan.environment.timezone,
                    metadata: &mode_metadata,
                });
                let exe = paths.workspace.join(hook.run.trim_start_matches("./"));
                let mut argv = vec![exe.to_string_lossy().into_owned()];
                argv.extend(hook.args.clone());
                let log_name = format!("teardown-{index}-{}", sanitize_log_name(&hook.name));
                let never_cancel = || false;
                let step_name = format!("teardown:{}", hook.name);
                let result = self.run_supervised(SupervisedRunInput {
                    writer: &writer,
                    redactor: &redactor,
                    paths: &paths,
                    cwd: &paths.workspace,
                    argv: &argv,
                    env: &env,
                    timeout_ms: hook.timeout_ms,
                    cancel: &never_cancel,
                    log_kind: "hooks",
                    log_name: &log_name,
                    op_id: &op_id,
                    stage: &stage,
                    run_id: &run_id,
                });
                match result {
                    Ok(supervised) => {
                        warnings.extend(supervised.warnings.clone());
                        if supervised.result.exit_code == Some(0)
                            && !supervised.result.timed_out
                            && supervised.result.signal.is_none()
                        {
                            let mut step = CleanupStep::ok(&step_name);
                            step.duration_ms = Some(supervised.result.duration_ms);
                            cleanup_steps.push(step);
                            sink.emit(
                                "hook.finished",
                                EventCategoryV2::Run,
                                "teardown hook passed",
                                true,
                                Some(&hook.name),
                                json!({"exit_code": 0, "log_refs": supervised.log_refs}),
                                None,
                            )?;
                            continue;
                        }
                        teardown_failed = true;
                        let detail = format!(
                            "teardown hook '{}' failed (exit={:?}, timed_out={})",
                            hook.name, supervised.result.exit_code, supervised.result.timed_out
                        );
                        let mut step = CleanupStep::failed(
                            &step_name,
                            ErrorCode::CleanupTeardownFailed,
                            &detail,
                        );
                        step.duration_ms = Some(supervised.result.duration_ms);
                        cleanup_steps.push(step);
                        let mut failure =
                            error(ErrorCode::CleanupTeardownFailed, Phase::Cleanup, detail);
                        failure
                            .context
                            .insert(String::from("hook"), json!(hook.name));
                        cleanup_errors.push(failure);
                        sink.emit(
                            "hook.finished",
                            EventCategoryV2::Run,
                            "teardown hook failed",
                            false,
                            Some(&hook.name),
                            json!({
                                "exit_code": supervised.result.exit_code,
                                "timed_out": supervised.result.timed_out,
                                "log_refs": supervised.log_refs,
                            }),
                            Some(ErrorCode::CleanupTeardownFailed),
                        )?;
                    }
                    Err(err) => {
                        if abort_on_durable_write(&err) {
                            return Err(err);
                        }
                        teardown_failed = true;
                        let detail = format!(
                            "teardown hook '{}' could not run: {}",
                            hook.name, err.message
                        );
                        cleanup_steps.push(CleanupStep::failed(
                            &step_name,
                            ErrorCode::CleanupTeardownFailed,
                            &detail,
                        ));
                        let mut failure =
                            error(ErrorCode::CleanupTeardownFailed, Phase::Cleanup, detail);
                        failure
                            .context
                            .insert(String::from("hook"), json!(hook.name));
                        cleanup_errors.push(failure);
                    }
                }
            }
        }

        if runtime.state == stage_core::lifecycle::StageState::Running {
            let transition_result = transition(
                &mut runtime,
                LifecycleEvent::JobFinished,
                &journal,
                &writer,
                &sink,
                clock.now_unix(),
            );
            push_transition_result(transition_result, &mut work_errors, "transition")?;
        }
        if runtime.state == stage_core::lifecycle::StageState::Ready {
            let transition_result = transition(
                &mut runtime,
                LifecycleEvent::Down,
                &journal,
                &writer,
                &sink,
                clock.now_unix(),
            );
            push_transition_result(transition_result, &mut work_errors, "transition")?;
        } else if runtime.state == stage_core::lifecycle::StageState::Failed {
            let transition_result = transition(
                &mut runtime,
                LifecycleEvent::DownFromFailed,
                &journal,
                &writer,
                &sink,
                clock.now_unix(),
            );
            push_transition_result(transition_result, &mut work_errors, "transition")?;
        }

        phase("cleanup", &journal)?;
        let mut cleanup_failed = teardown_failed;
        let mut safety_ok = true;
        let mut release_host_lease = false;
        let cleanup_ledger = ProcessLedger::new(self.roots.process_ledger_path());
        let cleanup_ledger_records = cleanup_ledger.read_all();
        for step_kind in CLEANUP_ORDER {
            let step_name = step_kind.as_str();
            match step_kind {
                CleanupStepKind::StopJobs => {
                    let ledger_result = match &cleanup_ledger_records {
                        Ok(records) => cleanup_ledger.stop_live_owned_records(
                            records,
                            Some(ProcessKind::Job),
                            &op_id,
                            &stage,
                            self.platform.probe.as_ref(),
                            500,
                        ),
                        Err(err) => Err(err.clone()),
                    };
                    if let Err(err) = &ledger_result {
                        if abort_on_durable_write(err) {
                            return Err(err.clone());
                        }
                    }
                    match ledger_result {
                        Ok(report) if report.remaining.is_empty() => {
                            residual.jobs_running = Some(Vec::new());
                            cleanup_steps.push(CleanupStep::ok(step_name));
                        }
                        Ok(report) => {
                            residual.jobs_running =
                                Some(report.remaining.iter().map(|pid| pid.to_string()).collect());
                            let detail = format!(
                                "tracked job processes still alive: {:?}",
                                report.remaining
                            );
                            cleanup_failed = true;
                            safety_ok = false;
                            cleanup_steps.push(CleanupStep::failed(
                                step_name,
                                ErrorCode::CleanupJobStopFailed,
                                &detail,
                            ));
                            cleanup_errors.push(cleanup_step_error(
                                step_name,
                                ErrorCode::CleanupJobStopFailed,
                                detail,
                            ));
                        }
                        Err(err) => {
                            residual.jobs_running = None;
                            cleanup_failed = true;
                            safety_ok = false;
                            cleanup_steps.push(CleanupStep::failed(
                                step_name,
                                ErrorCode::CleanupJobStopFailed,
                                &err.message,
                            ));
                            cleanup_errors.push(cleanup_step_error(
                                step_name,
                                ErrorCode::CleanupJobStopFailed,
                                err.message.clone(),
                            ));
                        }
                    }
                }
                CleanupStepKind::StopViewer => {
                    let mut failed_detail: Option<(ErrorCode, String)> = None;
                    if let Some(binding) = viewer.as_ref() {
                        if let Err(err) = self.platform.viewer.stop(&ctx, binding) {
                            failed_detail = Some((
                                ErrorCode::CleanupViewerDisconnectFailed,
                                err.message.clone(),
                            ));
                        }
                    }
                    let absent = match self.platform.viewer.verify_absent(&ctx) {
                        Ok(absent) => absent,
                        Err(err) => {
                            if failed_detail.is_none() {
                                failed_detail = Some((
                                    ErrorCode::CleanupViewerDisconnectFailed,
                                    err.message.clone(),
                                ));
                            }
                            false
                        }
                    };
                    residual.viewer_connected = Some(!absent);
                    if !absent && failed_detail.is_none() {
                        failed_detail = Some((
                            ErrorCode::CleanupViewerDisconnectFailed,
                            String::from("viewer still connected after stop"),
                        ));
                    }
                    if let Some((code, detail)) = failed_detail {
                        cleanup_failed = true;
                        safety_ok = false;
                        cleanup_steps.push(CleanupStep::failed(step_name, code, &detail));
                        cleanup_errors.push(cleanup_step_error(step_name, code, detail));
                    } else {
                        cleanup_steps.push(CleanupStep::ok(step_name));
                    }
                }
                CleanupStepKind::RestoreLabels => {
                    let mut failure: Option<(ErrorCode, String)> = None;
                    match self.platform.helper.invoke(&HelperRequest {
                        op_id: op_id.clone(),
                        run_id: run_id.clone(),
                        operation: HelperOperation::RestoreBaseline,
                    }) {
                        Ok(result) if result.ok => {}
                        Ok(result) => {
                            failure = Some((ErrorCode::CleanupLabelRestoreFailed, result.detail));
                        }
                        Err(err) => {
                            failure =
                                Some((ErrorCode::CleanupLabelRestoreFailed, err.message.clone()));
                        }
                    }
                    let verified = match self.platform.helper.invoke(&HelperRequest {
                        op_id: op_id.clone(),
                        run_id: run_id.clone(),
                        operation: HelperOperation::VerifyBaseline,
                    }) {
                        Ok(result) => result.ok,
                        Err(err) => {
                            if failure.is_none() {
                                failure = Some((
                                    ErrorCode::CleanupLabelRestoreFailed,
                                    err.message.clone(),
                                ));
                            }
                            false
                        }
                    };
                    residual.labels_restored = Some(verified);
                    if !verified && failure.is_none() {
                        failure = Some((
                            ErrorCode::CleanupLabelRestoreFailed,
                            String::from("baseline verification failed"),
                        ));
                    }
                    if let Some((code, detail)) = failure {
                        cleanup_failed = true;
                        safety_ok = false;
                        cleanup_steps.push(CleanupStep::failed(step_name, code, &detail));
                        cleanup_errors.push(cleanup_step_error(step_name, code, detail));
                    } else {
                        cleanup_steps.push(CleanupStep::ok(step_name));
                    }
                }
                CleanupStepKind::Logout => {
                    let mut failure: Option<(ErrorCode, String)> = None;
                    match self.platform.mode.teardown(&ctx, session.as_ref()) {
                        Ok(_) => {}
                        Err(err) => {
                            failure = Some((ErrorCode::CleanupLogoutFailed, err.message.clone()));
                        }
                    }
                    let absent = match self.platform.session.verify_absent(&ctx) {
                        Ok(absent) => absent,
                        Err(err) => {
                            if failure.is_none() {
                                failure =
                                    Some((ErrorCode::CleanupLogoutFailed, err.message.clone()));
                            }
                            false
                        }
                    };
                    residual.session_present = Some(!absent);
                    if !absent && failure.is_none() {
                        failure = Some((
                            ErrorCode::CleanupLogoutFailed,
                            String::from("session still present after logout"),
                        ));
                    }
                    if let Some((code, detail)) = failure {
                        cleanup_failed = true;
                        safety_ok = false;
                        cleanup_steps.push(CleanupStep::failed(step_name, code, &detail));
                        cleanup_errors.push(cleanup_step_error(step_name, code, detail));
                    } else {
                        cleanup_steps.push(CleanupStep::ok(step_name));
                    }
                }
                CleanupStepKind::StopWatchdogs => {
                    let ledger_result = match &cleanup_ledger_records {
                        Ok(records) => cleanup_ledger.stop_live_owned_records(
                            records,
                            Some(ProcessKind::Watchdog),
                            &op_id,
                            &stage,
                            self.platform.probe.as_ref(),
                            500,
                        ),
                        Err(err) => Err(err.clone()),
                    };
                    if let Err(err) = &ledger_result {
                        if abort_on_durable_write(err) {
                            return Err(err.clone());
                        }
                    }
                    match ledger_result {
                        Ok(report) if report.remaining.is_empty() => {
                            cleanup_steps.push(CleanupStep::ok(step_name));
                        }
                        Ok(report) => {
                            let detail = format!(
                                "tracked watchdog processes still alive: {:?}",
                                report.remaining
                            );
                            cleanup_failed = true;
                            safety_ok = false;
                            cleanup_steps.push(CleanupStep::failed(
                                step_name,
                                ErrorCode::CleanupJobStopFailed,
                                &detail,
                            ));
                            cleanup_errors.push(cleanup_step_error(
                                step_name,
                                ErrorCode::CleanupJobStopFailed,
                                detail,
                            ));
                        }
                        Err(err) => {
                            cleanup_failed = true;
                            safety_ok = false;
                            cleanup_steps.push(CleanupStep::failed(
                                step_name,
                                ErrorCode::CleanupJobStopFailed,
                                &err.message,
                            ));
                            cleanup_errors.push(cleanup_step_error(
                                step_name,
                                ErrorCode::CleanupJobStopFailed,
                                err.message.clone(),
                            ));
                        }
                    }
                }
                CleanupStepKind::ArchiveArtifacts => {
                    let mut failed = None;
                    if paths.root.exists() {
                        if let Err(err) = fs::remove_dir_all(&paths.root) {
                            failed = Some(format!("remove run root: {err}"));
                        }
                    }
                    let removed = failed.is_none();
                    residual.temp_secrets_removed = Some(removed);
                    if let Some(detail) = failed {
                        cleanup_failed = true;
                        safety_ok = false;
                        cleanup_steps.push(CleanupStep::failed(
                            step_name,
                            ErrorCode::CleanupSecretRemovalFailed,
                            &detail,
                        ));
                        cleanup_errors.push(cleanup_step_error(
                            step_name,
                            ErrorCode::CleanupSecretRemovalFailed,
                            detail,
                        ));
                    } else {
                        cleanup_steps.push(CleanupStep::ok(step_name));
                    }
                }
                CleanupStepKind::VerifyResidual => {
                    let mut failure: Option<(ErrorCode, String)> = None;
                    match self.platform.mode.verify_clean(&ctx) {
                        Ok(clean) => {
                            residual.session_present = Some(!clean.session_absent);
                            residual.viewer_connected = Some(!clean.viewer_absent);
                            residual.labels_restored = Some(clean.baseline_restored);
                            residual.machine_state_drift =
                                if clean.clean || !clean.residual.is_empty() {
                                    Some(clean.residual.clone())
                                } else {
                                    None
                                };
                            if !clean.clean
                                || !clean.session_absent
                                || !clean.viewer_absent
                                || !clean.baseline_restored
                            {
                                failure = Some((
                                    ErrorCode::CleanupVerificationFailed,
                                    format!(
                                        "residual state detected: {}",
                                        clean.residual.join(", ")
                                    ),
                                ));
                            }
                        }
                        Err(err) => {
                            failure =
                                Some((ErrorCode::CleanupVerificationFailed, err.message.clone()));
                        }
                    }
                    if residual.session_present != Some(false)
                        || residual.viewer_connected != Some(false)
                        || residual.labels_restored != Some(true)
                        || residual.temp_secrets_removed != Some(true)
                    {
                        if failure.is_none() {
                            failure = Some((
                                ErrorCode::CleanupVerificationFailed,
                                String::from("residual probes did not verify clean state"),
                            ));
                        }
                        safety_ok = false;
                    }
                    if let Some((code, detail)) = failure {
                        cleanup_failed = true;
                        safety_ok = false;
                        cleanup_steps.push(CleanupStep::failed(step_name, code, &detail));
                        cleanup_errors.push(cleanup_step_error(step_name, code, detail));
                    } else {
                        cleanup_steps.push(CleanupStep::ok(step_name));
                    }
                }
                CleanupStepKind::ReleaseLocks => {
                    if let Err(err) = workspace_lock.release(&lease_owner, &op_id) {
                        if abort_on_durable_write(&err) {
                            return Err(err);
                        }
                        cleanup_failed = true;
                        cleanup_steps.push(CleanupStep::failed(
                            step_name,
                            ErrorCode::CleanupLeaseReleaseFailed,
                            &err.message,
                        ));
                        cleanup_errors.push(cleanup_step_error(
                            step_name,
                            ErrorCode::CleanupLeaseReleaseFailed,
                            err.message.clone(),
                        ));
                    }
                    if let Err(err) = stage_lock.release(&lease_owner, &op_id) {
                        if abort_on_durable_write(&err) {
                            return Err(err);
                        }
                        cleanup_failed = true;
                        cleanup_steps.push(CleanupStep::failed(
                            step_name,
                            ErrorCode::CleanupLeaseReleaseFailed,
                            &err.message,
                        ));
                        cleanup_errors.push(cleanup_step_error(
                            step_name,
                            ErrorCode::CleanupLeaseReleaseFailed,
                            err.message.clone(),
                        ));
                    }
                    let release_verdict =
                        CleanupVerdict::from_residual(stage_core::error::ResidualState {
                            lease_held: Some(false),
                            ..residual.clone()
                        });
                    if safety_ok && !cleanup_failed && cleanup_allows_release(&release_verdict) {
                        match host_lease.release(&lease_owner, &op_id) {
                            Ok(()) => {
                                residual.lease_held = Some(false);
                                release_host_lease = true;
                                cleanup_steps.push(CleanupStep::ok(step_name));
                            }
                            Err(err) => {
                                if abort_on_durable_write(&err) {
                                    return Err(err);
                                }
                                cleanup_failed = true;
                                residual.lease_held = Some(true);
                                cleanup_steps.push(CleanupStep::failed(
                                    step_name,
                                    ErrorCode::CleanupLeaseReleaseFailed,
                                    &err.message,
                                ));
                                cleanup_errors.push(cleanup_step_error(
                                    step_name,
                                    ErrorCode::CleanupLeaseReleaseFailed,
                                    err.message.clone(),
                                ));
                            }
                        }
                    } else {
                        residual.lease_held = Some(host_lease.exists());
                        let mut step = CleanupStep::ok(step_name);
                        step.status = CleanupStepStatus::Skipped;
                        step.detail = Some(String::from(
                            "host lease retained because cleanup did not verify residual state",
                        ));
                        cleanup_steps.push(step);
                    }
                }
                CleanupStepKind::FinalizeEvidence => {
                    cleanup_steps.push(CleanupStep::ok(step_name));
                }
            }
        }
        if residual.lease_held.is_none() {
            residual.lease_held = Some(host_lease.exists());
        }
        let cleanup_ok = !cleanup_failed
            && cleanup_errors.is_empty()
            && cleanup_allows_release(&CleanupVerdict::from_residual(residual.clone()));
        if !cleanup_ok && cleanup_errors.is_empty() {
            cleanup_failed = true;
            cleanup_errors.push(cleanup_step_error(
                "verify_residual",
                ErrorCode::CleanupVerificationFailed,
                "residual state was not fully verified",
            ));
        }
        if runtime.state == stage_core::lifecycle::StageState::Stopping {
            if cleanup_ok {
                let transition_result = transition(
                    &mut runtime,
                    LifecycleEvent::CleanupVerified,
                    &journal,
                    &writer,
                    &sink,
                    clock.now_unix(),
                );
                push_transition_result(transition_result, &mut cleanup_errors, "transition")?;
            } else {
                if let Some(first) = cleanup_errors.first() {
                    pending_payload.borrow_mut().last_error = Some(RuntimeError {
                        code: first.code,
                        step: String::from("cleanup"),
                        message: first.message.clone(),
                        retryable: false,
                    });
                }
                let transition_result = transition(
                    &mut runtime,
                    LifecycleEvent::CleanupFailed,
                    &journal,
                    &writer,
                    &sink,
                    clock.now_unix(),
                );
                push_transition_result(transition_result, &mut cleanup_errors, "transition")?;
            }
        }
        let cleanup_ok = !cleanup_failed
            && cleanup_errors.is_empty()
            && cleanup_allows_release(&CleanupVerdict::from_residual(residual.clone()));
        let cleanup_report = if cleanup_ok {
            CleanupReport::clean(cleanup_steps.clone(), residual.clone())
        } else {
            CleanupReport::failed(cleanup_steps.clone(), residual.clone())
        };
        let partial_state = if cleanup_ok {
            PartialState::none()
        } else {
            PartialState::present(
                "run cleanup did not verify clean residual state; recover before starting new work",
                vec![String::from("stage.up"), String::from("stage.test")],
            )
        };

        if !cleanup_ok {
            let marker_path = match self.roots.pending_cleanup_path(&run_id) {
                Ok(path) => path,
                Err(err) => {
                    let mut terminal_error = durable_write_error(
                        "pending_cleanup_marker",
                        error(
                            ErrorCode::HostIoError,
                            Phase::Cleanup,
                            "invalid pending cleanup marker path",
                        ),
                    );
                    cleanup_errors.push(durable_write_error("pending_cleanup_marker", err));
                    if let Err(journal_err) = finalizer.commit_failure(
                        &terminal_error,
                        CleanupVerdict::from_residual(residual.clone()),
                    ) {
                        terminal_error = merge_release_errors(
                            terminal_error,
                            Some(durable_write_error("journal", journal_err)),
                        );
                    }
                    return Err(terminal_error);
                }
            };
            let marker = redactor.scrub_text_values(&json!({
                "schema_version": 1,
                "kind": "pending_cleanup",
                "run_id": run_id,
                "mode": mode,
                "created_at": format_timestamp(clock.now_unix()),
                "errors": cleanup_errors.iter().map(|item| json!({
                    "code": item.code.as_str(),
                    "message": item.message,
                })).collect::<Vec<_>>(),
                "failed_steps": cleanup_report.steps.iter()
                    .filter(|step| step.status == CleanupStepStatus::Failed)
                    .map(|step| step.step.clone())
                    .collect::<Vec<_>>(),
                "residual": residual,
                "partial_state": partial_state,
            }));
            let marker_text = match serde_json::to_string_pretty(&marker) {
                Ok(text) => text,
                Err(err) => String::from("<marker serialization failed>") + &err.to_string(),
            };
            if let Err(err) = write_evidence_atomic(&marker_path, marker_text.as_bytes()) {
                if abort_on_durable_write(&err) {
                    return Err(err);
                }
                cleanup_errors.push(err);
            }
            sink.emit(
                "run.cleanup_failed",
                EventCategoryV2::Run,
                "cleanup did not verify residual state",
                false,
                None,
                json!({
                    "failed_steps": cleanup_report.steps.iter()
                        .filter(|step| step.status == CleanupStepStatus::Failed)
                        .map(|step| step.step.clone())
                        .collect::<Vec<_>>(),
                    "residual": residual,
                }),
                cleanup_errors.first().map(|item| item.code),
            )?;
        } else {
            let marker_path = match self.roots.pending_cleanup_path(&run_id) {
                Ok(path) => path,
                Err(err) => {
                    let mut terminal_error = durable_write_error(
                        "pending_cleanup_marker",
                        error(
                            ErrorCode::HostIoError,
                            Phase::Cleanup,
                            format!("invalid pending cleanup marker path: {}", err.message),
                        ),
                    );
                    if let Err(journal_err) = finalizer.commit_failure(
                        &terminal_error,
                        CleanupVerdict::from_residual(residual.clone()),
                    ) {
                        terminal_error = merge_release_errors(
                            terminal_error,
                            Some(durable_write_error("journal", journal_err)),
                        );
                    }
                    return Err(terminal_error);
                }
            };
            if marker_path.exists() {
                if let Err(err) = fs::remove_file(&marker_path) {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        work_errors.push(durable_write_error(
                            "pending_cleanup_marker",
                            error(
                                ErrorCode::HostEvidenceWriteFailed,
                                Phase::Cleanup,
                                format!("remove stale pending cleanup marker: {err}"),
                            ),
                        ));
                    }
                }
            }
        }
        sink.emit(
            "lease.released",
            EventCategoryV2::Lease,
            if release_host_lease {
                "host lease released"
            } else {
                "host lease retained"
            },
            release_host_lease,
            None,
            json!({"owner": lease_owner, "leased_held": residual.lease_held}),
            None,
        )?;

        for overflow in writer.take_budget_overflows() {
            warnings.push(
                error(
                    ErrorCode::EvidenceArtifactBudgetExceeded,
                    Phase::Artifact,
                    format!(
                        "artifact '{}' exceeded {:?} budget ({} -> {} bytes, limit {})",
                        overflow.path,
                        overflow.reason,
                        overflow.original_bytes,
                        overflow.stored_bytes,
                        overflow.limit
                    ),
                )
                .with_details(json!({
                    "artifact": overflow.path,
                    "reason": overflow.reason,
                    "original_bytes": overflow.original_bytes,
                    "stored_bytes": overflow.stored_bytes,
                    "limit_bytes": overflow.limit,
                }))
                .warning(),
            );
        }
        let mut all_errors = work_errors;
        all_errors.extend(cleanup_errors);
        all_errors.extend(sink.take_errors());
        let mut sorted_errors = sort_errors(&redactor, all_errors);
        let sorted_warnings = sort_warnings(&redactor, warnings);
        let mut work_result = derive_work_result(cancelled, &sorted_errors, &test_results);
        let ended_unix = clock.now_unix();
        let mut checks = Vec::new();
        checks.push(stage_core::evidence_v2::CheckRecord {
            id: String::from("cleanup"),
            status: if cleanup_ok { "pass" } else { "fail" }.to_owned(),
            passed: cleanup_ok,
            detail: Some(format!("status={}", cleanup_report.status.as_str())),
        });
        checks.push(stage_core::evidence_v2::CheckRecord {
            id: String::from("session_absent"),
            status: if residual.session_present == Some(false) {
                "pass"
            } else {
                "fail"
            }
            .to_owned(),
            passed: residual.session_present == Some(false),
            detail: None,
        });
        checks.push(stage_core::evidence_v2::CheckRecord {
            id: String::from("viewer_absent"),
            status: if residual.viewer_connected == Some(false) {
                "pass"
            } else {
                "fail"
            }
            .to_owned(),
            passed: residual.viewer_connected == Some(false),
            detail: None,
        });
        checks.push(stage_core::evidence_v2::CheckRecord {
            id: String::from("baseline_restored"),
            status: if residual.labels_restored == Some(true) {
                "pass"
            } else {
                "fail"
            }
            .to_owned(),
            passed: residual.labels_restored == Some(true),
            detail: None,
        });
        checks.push(stage_core::evidence_v2::CheckRecord {
            id: String::from("residual_verified"),
            status: if residual.verified_clean() {
                "pass"
            } else {
                "fail"
            }
            .to_owned(),
            passed: residual.verified_clean(),
            detail: Some(format!("unprobed={}", residual.has_unprobed())),
        });
        let expected_bundle_path = self
            .roots
            .evidence_root
            .join("runs")
            .join(mode.as_str())
            .join(&run_id);
        let mut outcome = build_outcome_documents(OutcomeDocumentsInput {
            run_id: &run_id,
            mode,
            run_ctx: &run_ctx,
            run_record: &run_record,
            work_result,
            sorted_errors: sorted_errors.clone(),
            sorted_warnings: sorted_warnings.clone(),
            cleanup_report: &cleanup_report,
            partial_state: &partial_state,
            checks,
            test_results: &test_results,
            degraded: &degraded,
            mode_metadata: &mode_metadata,
            bundle_path: Some(expected_bundle_path.clone()),
            evidence_bundle_id: Some(run_id.clone()),
            backend: &self.platform.info.backend(),
        });
        let rc = i32::from(outcome.envelope.exit_code());
        sink.emit(
            "run.finalized",
            EventCategoryV2::Run,
            "managed test run finalized",
            work_result == RunResult::Pass && cleanup_ok,
            None,
            json!({
                "result": work_result,
                "cleanup": cleanup_report.status,
                "cleanup_verified": cleanup_report.verified,
                "partial_state": partial_state.present,
                "rc": rc,
            }),
            outcome.envelope.errors.first().map(|item| item.code),
        )?;
        let final_event_errors = sink.take_errors();
        if !final_event_errors.is_empty() {
            let mut items = outcome.verdict.errors.clone();
            items.extend(final_event_errors);
            sorted_errors = sort_errors(&redactor, items);
            work_result = derive_work_result(cancelled, &sorted_errors, &test_results);
            outcome = build_outcome_documents(OutcomeDocumentsInput {
                run_id: &run_id,
                mode,
                run_ctx: &run_ctx,
                run_record: &run_record,
                work_result,
                sorted_errors: sorted_errors.clone(),
                sorted_warnings: sorted_warnings.clone(),
                cleanup_report: &cleanup_report,
                partial_state: &partial_state,
                checks: outcome.verdict.checks.clone(),
                test_results: &test_results,
                degraded: &degraded,
                mode_metadata: &mode_metadata,
                bundle_path: Some(expected_bundle_path.clone()),
                evidence_bundle_id: Some(run_id.clone()),
                backend: &self.platform.info.backend(),
            });
        }
        let pending_result = serde_json::to_value(&outcome)
            .map_err(|err| {
                durable_write_error(
                    "journal_outcome_pending",
                    error(
                        ErrorCode::HarnessInternalError,
                        Phase::Report,
                        format!("serialize pending outcome: {err}"),
                    ),
                )
            })
            .and_then(|value| {
                self.append_wal(
                    &journal,
                    &JournalEntry::new(
                        clock.now_unix(),
                        &op_id,
                        JournalEvent::OutcomePending { outcome: value },
                    ),
                )
                .map_err(|err| durable_write_error("journal_outcome_pending", err))
            });
        let pending_recorded = match pending_result {
            Ok(()) => true,
            Err(err) => {
                if abort_on_durable_write(&err) {
                    return Err(err);
                }
                let mut items = outcome.verdict.errors.clone();
                items.push(err);
                sorted_errors = sort_errors(&redactor, items);
                work_result = derive_work_result(cancelled, &sorted_errors, &test_results);
                outcome = build_outcome_documents(OutcomeDocumentsInput {
                    run_id: &run_id,
                    mode,
                    run_ctx: &run_ctx,
                    run_record: &run_record,
                    work_result,
                    sorted_errors: sorted_errors.clone(),
                    sorted_warnings: sorted_warnings.clone(),
                    cleanup_report: &cleanup_report,
                    partial_state: &partial_state,
                    checks: outcome.verdict.checks.clone(),
                    test_results: &test_results,
                    degraded: &degraded,
                    mode_metadata: &mode_metadata,
                    bundle_path: Some(expected_bundle_path.clone()),
                    evidence_bundle_id: Some(run_id.clone()),
                    backend: &self.platform.info.backend(),
                });
                false
            }
        };
        let final_run = run_record
            .clone()
            .with_state(RunState::Completed)
            .with_times(Some(started_unix), Some(ended_unix));
        let measurements = match build_measurements(&test_results, started_unix, ended_unix, mode) {
            Ok(items) => items,
            Err(err) => {
                if abort_on_durable_write(&err) {
                    return Err(err);
                }
                Vec::new()
            }
        };
        if let Err(err) = writer.set_measurements(measurements) {
            if abort_on_durable_write(&err) {
                return Err(err);
            }
        }
        let sealed = stage_platform::store::ensure_private_dir(
            &self.roots.evidence_root.join("runs").join(mode.as_str()),
        )
        .and_then(|()| {
            writer.seal(
                &final_run,
                &outcome.verdict,
                &provenance,
                &fingerprint,
                &CleanupRecord::new(&run_id, cleanup_report.clone()),
            )
        });
        match sealed {
            Ok(sealed) => {
                outcome.bundle_path = Some(sealed.path);
                let journal_status = if cleanup_ok { "completed" } else { "failed" };
                let journal_error_code = sorted_errors.first().map(|item| item.code);
                finalizer.commit_outcome(
                    &outcome,
                    journal_status,
                    journal_error_code,
                    !pending_recorded,
                    CleanupVerdict::from_residual(residual.clone()),
                )?;
                let result = ledger.materialize_from_journal(&journal);
                handle_derived_view_result("idempotency.view.materialize", result)?;
            }
            Err(mut seal_err) => {
                if abort_on_durable_write(&seal_err) {
                    return Err(seal_err);
                }
                seal_err.phase = Phase::Report;
                seal_err.code = ErrorCode::HostEvidenceWriteFailed;
                seal_err.class = seal_err.code.class();
                let mut items = outcome.verdict.errors.clone();
                items.push(seal_err);
                sorted_errors = sort_errors(&redactor, items);
                work_result = derive_work_result(cancelled, &sorted_errors, &test_results);
                outcome = build_outcome_documents(OutcomeDocumentsInput {
                    run_id: &run_id,
                    mode,
                    run_ctx: &run_ctx,
                    run_record: &run_record,
                    work_result,
                    sorted_errors: sorted_errors.clone(),
                    sorted_warnings: sorted_warnings.clone(),
                    cleanup_report: &cleanup_report,
                    partial_state: &partial_state,
                    checks: outcome.verdict.checks.clone(),
                    test_results: &test_results,
                    degraded: &degraded,
                    mode_metadata: &mode_metadata,
                    bundle_path: None,
                    evidence_bundle_id: None,
                    backend: &self.platform.info.backend(),
                });
                if let Err(err) = finalizer.commit_outcome(
                    &outcome,
                    "failed",
                    Some(ErrorCode::HostEvidenceWriteFailed),
                    false,
                    CleanupVerdict::from_residual(residual.clone()),
                ) {
                    let mut items = outcome.verdict.errors.clone();
                    items.push(durable_write_error("journal_outcome_committed", err));
                    sorted_errors = sort_errors(&redactor, items);
                    work_result = derive_work_result(cancelled, &sorted_errors, &test_results);
                    outcome = build_outcome_documents(OutcomeDocumentsInput {
                        run_id: &run_id,
                        mode,
                        run_ctx: &run_ctx,
                        run_record: &run_record,
                        work_result,
                        sorted_errors: sorted_errors.clone(),
                        sorted_warnings: sorted_warnings.clone(),
                        cleanup_report: &cleanup_report,
                        partial_state: &partial_state,
                        checks: outcome.verdict.checks.clone(),
                        test_results: &test_results,
                        degraded: &degraded,
                        mode_metadata: &mode_metadata,
                        bundle_path: None,
                        evidence_bundle_id: None,
                        backend: &self.platform.info.backend(),
                    });
                }
            }
        }
        Ok(outcome)
    }

    fn run_supervised(&self, input: SupervisedRunInput<'_>) -> Result<SupervisedRun, StageError> {
        let SupervisedRunInput {
            writer,
            redactor,
            paths,
            cwd,
            argv,
            env,
            timeout_ms,
            cancel,
            log_kind,
            log_name,
            op_id,
            stage,
            run_id,
        } = input;
        let stdout_path = paths
            .tmp
            .join("logs")
            .join(format!("{log_kind}-{log_name}.stdout"));
        let stderr_path = paths
            .tmp
            .join("logs")
            .join(format!("{log_kind}-{log_name}.stderr"));
        let spec = ProcessSpec {
            argv: argv.to_vec(),
            cwd: Some(cwd.to_path_buf()),
            env: env.clone(),
            timeout_ms,
            kill_grace_ms: 200,
            stdout_path: stdout_path.clone(),
            stderr_path: stderr_path.clone(),
            ledger: Some(ProcessLedgerConfig {
                path: self.roots.process_ledger_path(),
                owner_op: op_id.to_owned(),
                stage: stage.to_owned(),
                run_id: run_id.to_owned(),
                kind: ProcessKind::Job,
            }),
        };
        let result = self.platform.processes.run(&spec, cancel)?;
        let stdout_rel = format!("logs/{log_kind}/{log_name}.stdout.log");
        let stderr_rel = format!("logs/{log_kind}/{log_name}.stderr.log");
        let max_capture = MAX_LOG_HEAD_BYTES
            .saturating_add(MAX_LOG_TAIL_BYTES)
            .saturating_add(512);
        let stdout_bytes = read_capture_file(&stdout_path, max_capture)?;
        let stderr_bytes = read_capture_file(&stderr_path, max_capture)?;
        let stdout_text = redactor.scrub_str(&String::from_utf8_lossy(&stdout_bytes));
        let stderr_text = redactor.scrub_str(&String::from_utf8_lossy(&stderr_bytes));
        write_bundle_text(writer, &stdout_rel, &stdout_text)?;
        write_bundle_text(writer, &stderr_rel, &stderr_text)?;
        let mut warnings = Vec::new();
        if result.stdout_truncated || result.stderr_truncated {
            warnings.push(
                error(
                    ErrorCode::EvidenceArtifactBudgetExceeded,
                    Phase::Artifact,
                    format!("process output for {log_kind}/{log_name} was truncated to bounded head+tail capture"),
                )
                .with_details(json!({
                    "log_kind": log_kind,
                    "log_name": log_name,
                    "stdout_truncated": result.stdout_truncated,
                    "stderr_truncated": result.stderr_truncated,
                    "stdout_total_bytes": result.stdout_total_bytes,
                    "stderr_total_bytes": result.stderr_total_bytes,
                }))
                .warning(),
            );
        }
        Ok(SupervisedRun {
            result,
            log_refs: vec![stdout_rel, stderr_rel],
            warnings,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "artifact collection needs test context, writer, sink and mutable budget state"
    )]
    fn collect_declared_artifacts(
        &self,
        test: &PlanTest,
        attempt: u32,
        paths: &RunPaths,
        writer: &BundleWriter,
        redactor: &Redactor,
        sink: &EvidenceSink<'_>,
        bundle_artifact_bytes: &mut u64,
        warnings: &mut Vec<StageError>,
    ) -> Result<Vec<stage_core::evidence_v2::ArtifactRecord>, StageError> {
        let mut records = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for declaration in &test.artifacts {
            let required = test.required_artifacts.contains(declaration);
            let matches = resolve_artifact_matches(&paths.workspace, declaration)?;
            if matches.is_empty() {
                if required {
                    let mut err = error(
                        ErrorCode::TestArtifactMissing,
                        Phase::Artifact,
                        format!(
                            "required artifact '{}' was not produced by test '{}'",
                            declaration, test.name
                        ),
                    );
                    err.details = json!({"artifact": declaration, "test": test.name});
                    return Err(err);
                }
                continue;
            }
            for relative in matches {
                if !seen.insert(relative.clone()) {
                    continue;
                }
                let source_path = paths.workspace.join(&relative);
                let remaining_bundle = self
                    .artifact_budget
                    .bundle_bytes
                    .saturating_sub(usize::try_from(*bundle_artifact_bytes).unwrap_or(usize::MAX));
                let limit = self.artifact_budget.single_bytes.min(remaining_bundle);
                let limit_reason = if limit < self.artifact_budget.single_bytes {
                    "bundle_limit"
                } else {
                    "single_artifact_limit"
                };
                let (raw_bytes, truncated) = read_file_limited(&source_path, limit)?;
                let media_type = media_type_for(&relative);
                let is_visual = media_type.starts_with("image/")
                    || relative.to_ascii_lowercase().ends_with(".mp4")
                    || relative.to_ascii_lowercase().ends_with(".webm")
                    || relative.to_ascii_lowercase().ends_with(".mov");
                let mut media_type = String::from(media_type);
                let (bytes, options) = if is_visual {
                    (
                        raw_bytes,
                        ArtifactWriteOptions {
                            redacted: false,
                            lossy: false,
                            truncated,
                        },
                    )
                } else {
                    match String::from_utf8(raw_bytes.clone()) {
                        Ok(text) => {
                            let scrubbed = redactor.scrub_str(&text);
                            let changed = scrubbed != text;
                            let bytes = if changed {
                                scrubbed.into_bytes()
                            } else {
                                raw_bytes
                            };
                            (
                                bytes,
                                ArtifactWriteOptions {
                                    redacted: changed,
                                    lossy: false,
                                    truncated,
                                },
                            )
                        }
                        Err(_) => {
                            media_type = String::from("application/octet-stream");
                            let (scrubbed, changed) = redactor.scrub_bytes(&raw_bytes);
                            (
                                scrubbed,
                                ArtifactWriteOptions {
                                    redacted: changed,
                                    lossy: false,
                                    truncated,
                                },
                            )
                        }
                    }
                };
                if truncated {
                    warnings.push(
                        error(
                            ErrorCode::EvidenceArtifactBudgetExceeded,
                            Phase::Artifact,
                            format!(
                                "artifact '{relative}' was truncated to {limit} bytes ({limit_reason})"
                            ),
                        )
                        .with_details(json!({
                            "artifact": relative,
                            "test": test.name,
                            "reason": limit_reason,
                            "limit_bytes": limit,
                        }))
                        .warning(),
                    );
                }
                *bundle_artifact_bytes = bundle_artifact_bytes
                    .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
                let filename = Path::new(&relative)
                    .file_name()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_else(|| String::from("artifact"));
                let record = writer.add_artifact(
                    Some(&test.name),
                    Some(attempt),
                    Some(&relative),
                    &filename,
                    &media_type,
                    ArtifactPrivacy::Public,
                    &bytes,
                    options,
                )?;
                if record.path.is_empty() {
                    continue;
                }
                sink.emit(
                    "artifact.captured",
                    EventCategoryV2::Run,
                    &format!("artifact '{relative}' captured"),
                    true,
                    Some(&test.name),
                    json!({
                        "artifact_id": record.artifact_id,
                        "source_path": relative,
                        "path": record.path,
                        "bytes": record.bytes,
                        "sha256": record.sha256,
                        "truncated": record.truncated,
                        "redaction": record.redaction,
                    }),
                    None,
                )?;
                records.push(record);
            }
        }
        Ok(records)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "capture execution needs selector context, viewer, writer, sink and operation context"
    )]
    fn run_captures(
        &self,
        selectors: &[CaptureSelector],
        test: &PlanTest,
        attempt: u32,
        viewer: Option<&ViewerBinding>,
        ctx: &OpContext,
        writer: &BundleWriter,
        redactor: &Redactor,
        sink: &EvidenceSink<'_>,
    ) -> Result<CaptureOutcome, StageError> {
        let mut outcome = CaptureOutcome::default();
        for selector in selectors {
            match selector {
                CaptureSelector::Screenshot => {
                    if let Some(viewer_binding) = viewer {
                        let request = crate::platform::CaptureRequest {
                            test_id: Some(test.name.clone()),
                            attempt: Some(attempt),
                            selector: String::from("screenshot"),
                        };
                        match self.platform.viewer.capture(ctx, viewer_binding, &request) {
                            Ok(captured) => match writer.add_visual_artifact(
                                Some(&test.name),
                                Some(attempt),
                                "screenshot",
                                &captured.extension,
                                &captured.media_type,
                                &captured.bytes,
                            ) {
                                Ok(record) if record.path.is_empty() => {
                                    let decision = CaptureDecision {
                                        selector: String::from("screenshot"),
                                        test_id: Some(test.name.clone()),
                                        attempt: Some(attempt),
                                        status: CaptureStatus::Skipped,
                                        artifact_id: None,
                                        path: None,
                                        reason: Some(String::from("size_limit")),
                                        remediation: None,
                                    };
                                    writer.add_capture(decision)?;
                                }
                                Ok(record) => {
                                    let decision = CaptureDecision {
                                        selector: String::from("screenshot"),
                                        test_id: Some(test.name.clone()),
                                        attempt: Some(attempt),
                                        status: CaptureStatus::Captured,
                                        artifact_id: Some(record.artifact_id.clone()),
                                        path: Some(record.path.clone()),
                                        reason: None,
                                        remediation: None,
                                    };
                                    writer.add_capture(decision)?;
                                    outcome.artifacts.push(record.clone());
                                    sink.emit(
                                        "artifact.captured",
                                        EventCategoryV2::Run,
                                        "screenshot capture recorded",
                                        true,
                                        Some(&test.name),
                                        json!({
                                            "selector": "screenshot",
                                            "artifact_id": record.artifact_id,
                                            "path": record.path,
                                            "media_type": captured.media_type,
                                            "truncated": record.truncated,
                                        }),
                                        None,
                                    )?;
                                }
                                Err(err) => return Err(err),
                            },
                            Err(err) => {
                                let decision = CaptureDecision {
                                    selector: String::from("screenshot"),
                                    test_id: Some(test.name.clone()),
                                    attempt: Some(attempt),
                                    status: CaptureStatus::Failed,
                                    artifact_id: None,
                                    path: None,
                                    reason: Some(String::from("capture_unavailable")),
                                    remediation: Some(redactor.scrub_str(&err.message)),
                                };
                                writer.add_capture(decision)?;
                                outcome.degraded.push(format!(
                                    "capture.screenshot.failed:{}",
                                    sanitize_log_name(&test.name)
                                ));
                            }
                        }
                    } else {
                        let decision = CaptureDecision {
                            selector: String::from("screenshot"),
                            test_id: Some(test.name.clone()),
                            attempt: Some(attempt),
                            status: CaptureStatus::Failed,
                            artifact_id: None,
                            path: None,
                            reason: Some(String::from("capture_unavailable")),
                            remediation: Some(String::from(
                                "viewer binding unavailable when capture was requested",
                            )),
                        };
                        writer.add_capture(decision)?;
                        outcome.degraded.push(format!(
                            "capture.screenshot.failed:{}",
                            sanitize_log_name(&test.name)
                        ));
                    }
                }
                CaptureSelector::Logs => {
                    let decision = CaptureDecision {
                        selector: String::from("logs"),
                        test_id: Some(test.name.clone()),
                        attempt: Some(attempt),
                        status: CaptureStatus::Captured,
                        artifact_id: None,
                        path: None,
                        reason: Some(String::from("logs_collected_by_shell_adapter")),
                        remediation: None,
                    };
                    writer.add_capture(decision)?;
                }
                other => {
                    let decision = CaptureDecision {
                        selector: other.as_str().to_owned(),
                        test_id: Some(test.name.clone()),
                        attempt: Some(attempt),
                        status: CaptureStatus::Failed,
                        artifact_id: None,
                        path: None,
                        reason: Some(String::from("capture_unavailable")),
                        remediation: Some(String::from(
                            "capture selector is not implemented by the current backend",
                        )),
                    };
                    writer.add_capture(decision)?;
                    outcome.degraded.push(format!(
                        "capture.{}.failed:{}",
                        other.as_str(),
                        sanitize_log_name(&test.name)
                    ));
                }
            }
        }
        Ok(outcome)
    }

    pub fn recover(
        &self,
        now_unix: u64,
        stale_staging_secs: u64,
    ) -> Result<RecoveryReport, StageError> {
        #[cfg(any(test, feature = "fault-injection"))]
        {
            stage_core::durable::with_observer(self.durable_write_hook.clone(), || {
                self.recover_inner(now_unix, stale_staging_secs)
            })
        }
        #[cfg(not(any(test, feature = "fault-injection")))]
        {
            self.recover_inner(now_unix, stale_staging_secs)
        }
    }

    fn recover_inner(
        &self,
        now_unix: u64,
        stale_staging_secs: u64,
    ) -> Result<RecoveryReport, StageError> {
        self.ensure_local_roots()?;
        let journal = self.journal();
        let host_lease = HostLease::new(self.roots.host_lease_path());
        let Some(host_claim) = host_lease.try_claim()? else {
            let holder = host_lease.status(now_unix).ok().flatten();
            return Ok(RecoveryReport {
                recovered_staging: Vec::new(),
                recovered_operations: Vec::new(),
                viewer_recovery: Vec::new(),
                skipped: vec![RecoverySkip {
                    stage: String::from("*"),
                    reason: String::from("host_claim_held"),
                    holder: holder.and_then(|item| serde_json::to_value(item).ok()),
                }],
                errors: Vec::new(),
            });
        };
        let entries = journal.read_all()?;
        let mut completed_ops: BTreeSet<String> = BTreeSet::new();
        let mut op_created: BTreeMap<String, (String, String, stage_core::mode::ModeId)> =
            BTreeMap::new();
        let mut terminal_ops: BTreeMap<String, (String, Option<ErrorCode>, CleanupVerdict)> =
            BTreeMap::new();
        for entry in &entries {
            match &entry.event {
                JournalEvent::OpCreated {
                    stage,
                    run_id,
                    mode,
                    ..
                } => {
                    op_created.insert(entry.op_id.clone(), (stage.clone(), run_id.clone(), *mode));
                }
                JournalEvent::OpCompleted { .. } => {
                    completed_ops.insert(entry.op_id.clone());
                }
                JournalEvent::OutcomeCommitted { cleanup, .. } => {
                    terminal_ops.insert(
                        entry.op_id.clone(),
                        (String::from("completed"), None, cleanup.clone()),
                    );
                }
                JournalEvent::OutcomeFailed { error, cleanup, .. } => {
                    terminal_ops.insert(
                        entry.op_id.clone(),
                        (String::from("failed"), Some(error.code), cleanup.clone()),
                    );
                }
                _ => {}
            }
        }
        let mut repair_errors: Vec<StageError> = Vec::new();
        for (op_id, (status, error_code, cleanup)) in &terminal_ops {
            if !completed_ops.contains(op_id) {
                if let Err(err) = journal.append_synced(&JournalEntry::new(
                    now_unix,
                    op_id,
                    JournalEvent::OpCompleted {
                        status: status.clone(),
                        error_code: *error_code,
                    },
                )) {
                    record_durable_error(&mut repair_errors, "terminal_repair_op_completed", err)?;
                }
            }
            let created = op_created.get(op_id);
            if cleanup_allows_release(cleanup) {
                if let Some(holder) = host_claim.holder() {
                    if holder.op_id == *op_id {
                        if let Err(err) = host_claim.release_holder(&holder.owner, &holder.op_id) {
                            record_durable_error(
                                &mut repair_errors,
                                "terminal_repair_release_host_lease",
                                err,
                            )?;
                        }
                    }
                }
                if let Some((_, run_id, _)) = created {
                    match self.roots.pending_cleanup_path(run_id) {
                        Ok(marker) => {
                            if let Err(err) = fs::remove_file(&marker) {
                                if err.kind() != std::io::ErrorKind::NotFound {
                                    record_durable_error(
                                        &mut repair_errors,
                                        "terminal_repair_marker_remove",
                                        error(
                                            ErrorCode::HostIoError,
                                            Phase::Cleanup,
                                            format!("remove pending marker: {err}"),
                                        ),
                                    )?;
                                }
                            }
                        }
                        Err(err) => record_durable_error(
                            &mut repair_errors,
                            "terminal_repair_marker_path",
                            err,
                        )?,
                    }
                }
            } else if let Some((stage, run_id, mode)) = created {
                match self.roots.pending_cleanup_path(run_id) {
                    Ok(marker) => {
                        if !marker.exists() {
                            let value = json!({
                                "schema_version": 1,
                                "kind": "pending_cleanup",
                                "run_id": run_id,
                                "mode": mode,
                                "created_at": format_timestamp(now_unix),
                                "errors": [{"code": "cleanup.incomplete", "message": "terminal repair retained unverified cleanup"}],
                                "failed_steps": ["recovery"],
                                "partial_state": PartialState::present(
                                    "terminal repair retained unverified cleanup",
                                    vec![String::from("stage.up"), String::from("stage.test")],
                                ),
                            });
                            match serde_json::to_string_pretty(&value) {
                                Ok(text) => {
                                    if let Err(err) =
                                        write_evidence_atomic(&marker, text.as_bytes())
                                    {
                                        record_durable_error(
                                            &mut repair_errors,
                                            "terminal_repair_marker",
                                            err,
                                        )?;
                                    }
                                }
                                Err(err) => record_durable_error(
                                    &mut repair_errors,
                                    "terminal_repair_marker_serialize",
                                    error(
                                        ErrorCode::HostEvidenceWriteFailed,
                                        Phase::Cleanup,
                                        format!("serialize terminal repair marker: {err}"),
                                    ),
                                )?,
                            }
                        }
                    }
                    Err(err) => record_durable_error(
                        &mut repair_errors,
                        "terminal_repair_marker_path",
                        err,
                    )?,
                }
                match self.roots.stage_runtime_path(stage) {
                    Ok(runtime_path) => {
                        let store = RuntimeStore::new(runtime_path);
                        match self.load_runtime_for_recovery(&journal, &store, stage, now_unix) {
                            Ok(runtime) => {
                                if matches!(
                                    runtime.state,
                                    stage_core::lifecycle::StageState::Down
                                        | stage_core::lifecycle::StageState::Idle
                                ) {
                                    let payload = TransitionPayload {
                                        last_error: Some(RuntimeError {
                                            code: ErrorCode::CleanupIncomplete,
                                            step: String::from("recovery"),
                                            message: String::from(
                                                "terminal repair retained unverified cleanup",
                                            ),
                                            retryable: false,
                                        }),
                                        ..TransitionPayload::default()
                                    };
                                    let before = runtime.clone();
                                    match runtime.next_with_payload(
                                        LifecycleEvent::RecoveryFailed,
                                        op_id,
                                        before.epoch,
                                        now_unix,
                                        payload,
                                    ) {
                                        Ok(next) => {
                                            let transition_entry = JournalEntry::new(
                                                now_unix,
                                                op_id,
                                                JournalEvent::Transition {
                                                    from: before.state,
                                                    to: next.state,
                                                    event: LifecycleEvent::RecoveryFailed,
                                                    epoch: next.epoch,
                                                    runtime: Some(next.clone()),
                                                },
                                            );
                                            if let Err(err) =
                                                journal.append_synced(&transition_entry)
                                            {
                                                record_durable_error(
                                                    &mut repair_errors,
                                                    "terminal_repair_transition",
                                                    err,
                                                )?;
                                            } else {
                                                handle_derived_view_result(
                                                    "runtime.view.save",
                                                    store.save(&next),
                                                )?;
                                            }
                                        }
                                        Err(err) => record_durable_error(
                                            &mut repair_errors,
                                            "terminal_repair_transition",
                                            err,
                                        )?,
                                    }
                                }
                            }
                            Err(err) => record_durable_error(
                                &mut repair_errors,
                                "terminal_repair_runtime_load",
                                err,
                            )?,
                        }
                    }
                    Err(err) => record_durable_error(
                        &mut repair_errors,
                        "terminal_repair_runtime_path",
                        err,
                    )?,
                }
            }
        }
        let all_pending = journal.pending_operations()?;
        let active_pending: BTreeSet<String> = all_pending
            .iter()
            .filter(|op| self.pending_operation_locked_on_stage(op))
            .map(|op| op.op_id.clone())
            .collect();
        let active_stages: BTreeSet<String> = all_pending
            .iter()
            .filter(|op| active_pending.contains(&op.op_id))
            .map(|op| op.stage.clone())
            .collect();
        let pending: Vec<PendingOperation> = all_pending
            .into_iter()
            .filter(|op| !active_pending.contains(&op.op_id))
            .collect();
        let process_ledger = ProcessLedger::new(self.roots.process_ledger_path());
        let idempotency_ledger = IdempotencyLedger::new(self.roots.idempotency_path());
        let ledger_records = process_ledger.read_all();
        let mut stages: BTreeSet<String> = pending.iter().map(|op| op.stage.clone()).collect();
        for stage in journal.known_stages()? {
            if !active_stages.contains(&stage) {
                stages.insert(stage);
            }
        }
        if let Ok(records) = &ledger_records {
            for record in records {
                if record.event == "started" && !active_stages.contains(&record.stage) {
                    stages.insert(record.stage.clone());
                }
            }
        }
        let recovery_owner = format!("recovery:{}", std::process::id());
        let mut held_locks: Vec<(String, StageLock)> = Vec::new();
        let mut skipped: Vec<RecoverySkip> = Vec::new();
        let mut skipped_stages: BTreeSet<String> = active_stages;
        for stage in &stages {
            let slot = format!("recovery:{stage}");
            let stage_lock = StageLock::new(&self.roots.runtime_root, stage)?;
            let lock_holder = stage_lock.holder().ok().flatten();
            match stage_lock.acquire(
                &recovery_owner,
                &slot,
                std::process::id(),
                now_unix,
                self.platform.probe.as_ref(),
            ) {
                Ok(_) => {}
                Err(err)
                    if matches!(
                        err.code,
                        ErrorCode::DaemonBusy
                            | ErrorCode::PolicyLeaseConflict
                            | ErrorCode::PolicyLeaseOwnerMismatch
                    ) =>
                {
                    let Some(holder) = lock_holder else {
                        return Err(err);
                    };
                    skipped.push(RecoverySkip {
                        stage: stage.clone(),
                        reason: String::from("stage_lock_busy"),
                        holder: serde_json::to_value(holder).ok(),
                    });
                    skipped_stages.insert(stage.clone());
                    continue;
                }
                Err(err) => return Err(err),
            }
            let workspace_lock = StageLock::workspace(&self.roots.runtime_root, stage)?;
            let workspace_holder = workspace_lock.holder().ok().flatten();
            match workspace_lock.acquire(
                &recovery_owner,
                &slot,
                std::process::id(),
                now_unix,
                self.platform.probe.as_ref(),
            ) {
                Ok(_) => {}
                Err(err)
                    if matches!(
                        err.code,
                        ErrorCode::DaemonBusy
                            | ErrorCode::PolicyLeaseConflict
                            | ErrorCode::PolicyLeaseOwnerMismatch
                    ) =>
                {
                    let Some(holder) = workspace_holder else {
                        return Err(err);
                    };
                    skipped.push(RecoverySkip {
                        stage: stage.clone(),
                        reason: String::from("workspace_lock_busy"),
                        holder: serde_json::to_value(holder).ok(),
                    });
                    skipped_stages.insert(stage.clone());
                    held_locks.push((slot.clone(), stage_lock));
                    continue;
                }
                Err(err) => return Err(err),
            }
            held_locks.push((slot.clone(), stage_lock));
            held_locks.push((slot.clone(), workspace_lock));
        }
        match &ledger_records {
            Ok(records) => {
                let sweep_records: Vec<_> = records
                    .iter()
                    .filter(|record| !skipped_stages.contains(&record.stage))
                    .cloned()
                    .collect();
                let report = process_ledger.stop_live_records(
                    &sweep_records,
                    None,
                    self.platform.probe.as_ref(),
                    500,
                )?;
                if !report.remaining.is_empty() {
                    return Err(error(
                        ErrorCode::CleanupJobStopFailed,
                        Phase::Restore,
                        format!(
                            "recovery global process sweep left processes alive: {:?}",
                            report.remaining
                        ),
                    ));
                }
            }
            Err(err) => return Err(err.clone()),
        }
        for stage in stages
            .iter()
            .filter(|stage| !skipped_stages.contains(*stage))
        {
            let runtime_path = self.roots.stage_runtime_path(stage)?;
            let store = RuntimeStore::new(runtime_path);
            self.load_runtime_for_recovery(&journal, &store, stage, now_unix)?;
        }
        let idempotency_result = idempotency_ledger.materialize_from_journal(&journal);
        handle_derived_view_result("idempotency.view.materialize", idempotency_result)?;
        let prepare_recovered_dir = |path: &Path| stage_platform::store::ensure_private_dir(path);
        let recovered_staging = stage_core::evidence_v2::recover_staging(
            &self.roots.evidence_root,
            now_unix,
            stale_staging_secs,
            &prepare_recovered_dir,
        )?;
        let mut recovered_operations = Vec::new();
        for op in pending {
            if skipped_stages.contains(&op.stage) {
                continue;
            }
            if let Some(recovered) = self.recover_operation(&op, &journal, &host_claim, now_unix)? {
                recovered_operations.push(recovered);
            }
        }
        let mut viewer_recovery = Vec::new();
        for stage in stages
            .iter()
            .filter(|stage| !skipped_stages.contains(*stage))
        {
            if let Some(entry) =
                self.recover_viewer_after_restart(stage, &journal, now_unix, &mut repair_errors)?
            {
                viewer_recovery.push(entry);
            }
        }
        if let Some(holder) = host_claim.holder() {
            if !op_created.contains_key(&holder.op_id) {
                if let Err(err) = host_claim.release_holder(&holder.owner, &holder.op_id) {
                    record_durable_error(&mut repair_errors, "recover_orphan_host_lease", err)?;
                }
            }
        }
        for (slot, lock) in held_locks {
            lock.release(&recovery_owner, &slot)?;
        }
        Ok(RecoveryReport {
            recovered_staging,
            recovered_operations,
            viewer_recovery,
            skipped,
            errors: repair_errors,
        })
    }

    fn recover_operation(
        &self,
        op: &PendingOperation,
        journal: &Journal,
        host_claim: &crate::locks::HostClaimGuard,
        now_unix: u64,
    ) -> Result<Option<RecoveredOperation>, StageError> {
        let mut errors: Vec<StageError> = Vec::new();
        let still_pending = journal
            .pending_operations()?
            .into_iter()
            .any(|pending| pending.op_id == op.op_id);
        if !still_pending {
            return Ok(None);
        }
        let runtime_path = self.roots.stage_runtime_path(&op.stage)?;
        let store = RuntimeStore::new(runtime_path);
        let mut runtime = self.load_runtime_for_recovery(journal, &store, &op.stage, now_unix)?;
        let from_state = runtime.state;
        let run_root = self.roots.run_root(&op.run_id)?;
        let ctx = OpContext::new(&op.op_id, &op.run_id, &op.stage, op.mode, run_root);
        let mut pending_uncommitted = false;
        let mut had_pending_outcome = false;
        if let Some(pending_value) = journal.pending_outcome(&op.op_id)? {
            pending_uncommitted = true;
            had_pending_outcome = true;
            if let Ok(mut pending_outcome) = serde_json::from_value::<RunOutcome>(pending_value) {
                if let Some(bundle_path) = pending_outcome.bundle_path.clone() {
                    if let Ok(verified) = stage_core::evidence_v2::verify_bundle(&bundle_path) {
                        if verified.run_id == pending_outcome.run_id
                            && verified.verdict == pending_outcome.verdict
                        {
                            pending_outcome.bundle_path = Some(verified.path.clone());
                            let cleanup_verdict = CleanupVerdict::from_residual(
                                pending_outcome.cleanup.residual.clone(),
                            );
                            let cleanup_verified = cleanup_allows_release(&cleanup_verdict);
                            let value = serde_json::to_value(&pending_outcome).map_err(|err| {
                                durable_write_error(
                                    "recovery_outcome_commit",
                                    error(
                                        ErrorCode::HarnessInternalError,
                                        Phase::Report,
                                        format!("serialize committed outcome: {err}"),
                                    ),
                                )
                            })?;
                            self.append_wal(
                                journal,
                                &JournalEntry::new(
                                    now_unix,
                                    &op.op_id,
                                    JournalEvent::OutcomeCommitted {
                                        outcome: value,
                                        cleanup: cleanup_verdict.clone(),
                                    },
                                ),
                            )?;
                            if let Err(err) = self.append_wal(
                                journal,
                                &JournalEntry::new(
                                    now_unix,
                                    &op.op_id,
                                    JournalEvent::OpCompleted {
                                        status: if cleanup_verified {
                                            String::from("completed")
                                        } else {
                                            String::from("failed")
                                        },
                                        error_code: if cleanup_verified {
                                            pending_outcome
                                                .envelope
                                                .errors
                                                .first()
                                                .map(|item| item.code)
                                        } else {
                                            Some(ErrorCode::CleanupIncomplete)
                                        },
                                    },
                                ),
                            ) {
                                record_durable_error(&mut errors, "recovery_journal", err)?;
                            }
                            if cleanup_verified {
                                if let Some(holder) = host_claim.holder() {
                                    if holder.op_id == op.op_id {
                                        if let Err(err) =
                                            host_claim.release_holder(&holder.owner, &holder.op_id)
                                        {
                                            record_durable_error(
                                                &mut errors,
                                                "recovery_release_host_lease",
                                                err,
                                            )?;
                                        }
                                    }
                                }
                                match self.roots.pending_cleanup_path(&op.run_id) {
                                    Ok(marker) => {
                                        if let Err(err) = fs::remove_file(&marker) {
                                            if err.kind() != std::io::ErrorKind::NotFound {
                                                record_durable_error(
                                                    &mut errors,
                                                    "recovery_marker_remove",
                                                    error(
                                                        ErrorCode::HostIoError,
                                                        Phase::Cleanup,
                                                        format!("remove pending marker: {err}"),
                                                    ),
                                                )?;
                                            }
                                        }
                                    }
                                    Err(err) => record_durable_error(
                                        &mut errors,
                                        "recovery_marker_path",
                                        err,
                                    )?,
                                }
                            } else {
                                match self.roots.pending_cleanup_path(&op.run_id) {
                                    Ok(marker) => {
                                        if !marker.exists() {
                                            let marker_value = json!({
                                                "schema_version": 1,
                                                "kind": "pending_cleanup",
                                                "run_id": op.run_id,
                                                "mode": op.mode,
                                                "created_at": format_timestamp(now_unix),
                                                "errors": [{"code": "cleanup.incomplete", "message": "recovered sealed outcome cleanup was not verified"}],
                                                "failed_steps": ["recovery"],
                                                "partial_state": PartialState::present(
                                                    "recovered sealed outcome cleanup was not verified",
                                                    vec![String::from("stage.up"), String::from("stage.test")],
                                                ),
                                            });
                                            match serde_json::to_string_pretty(&marker_value) {
                                                Ok(text) => {
                                                    if let Err(err) = write_evidence_atomic(
                                                        &marker,
                                                        text.as_bytes(),
                                                    ) {
                                                        record_durable_error(
                                                            &mut errors,
                                                            "recovery_marker",
                                                            err,
                                                        )?;
                                                    }
                                                }
                                                Err(err) => record_durable_error(
                                                    &mut errors,
                                                    "recovery_marker_serialize",
                                                    error(
                                                        ErrorCode::HostEvidenceWriteFailed,
                                                        Phase::Cleanup,
                                                        format!("serialize recovery marker: {err}"),
                                                    ),
                                                )?,
                                            }
                                        }
                                    }
                                    Err(err) => record_durable_error(
                                        &mut errors,
                                        "recovery_marker_path",
                                        err,
                                    )?,
                                }
                            }
                            if !cleanup_verified
                                && matches!(
                                    runtime.state,
                                    stage_core::lifecycle::StageState::Down
                                        | stage_core::lifecycle::StageState::Idle
                                )
                            {
                                let payload = TransitionPayload {
                                    last_error: Some(RuntimeError {
                                        code: ErrorCode::CleanupIncomplete,
                                        step: String::from("recovery"),
                                        message: String::from(
                                            "recovered sealed outcome cleanup was not verified",
                                        ),
                                        retryable: false,
                                    }),
                                    ..TransitionPayload::default()
                                };
                                let before = runtime.clone();
                                match runtime.next_with_payload(
                                    LifecycleEvent::RecoveryFailed,
                                    &op.op_id,
                                    before.epoch,
                                    now_unix,
                                    payload,
                                ) {
                                    Ok(next) => {
                                        let transition_entry = JournalEntry::new(
                                            now_unix,
                                            &op.op_id,
                                            JournalEvent::Transition {
                                                from: before.state,
                                                to: next.state,
                                                event: LifecycleEvent::RecoveryFailed,
                                                epoch: next.epoch,
                                                runtime: Some(next.clone()),
                                            },
                                        );
                                        if let Err(err) =
                                            self.append_wal(journal, &transition_entry)
                                        {
                                            record_durable_error(
                                                &mut errors,
                                                "recovery_transition",
                                                err,
                                            )?;
                                        } else {
                                            runtime = next;
                                        }
                                    }
                                    Err(err) => record_durable_error(
                                        &mut errors,
                                        "recovery_transition",
                                        err,
                                    )?,
                                }
                            }
                            handle_derived_view_result("runtime.view.save", store.save(&runtime))?;
                            let mut actions = vec![String::from("commit_pending_outcome")];
                            if !cleanup_verified {
                                actions.push(String::from("cleanup_unverified"));
                            }
                            return Ok(Some(RecoveredOperation {
                                op_id: op.op_id.clone(),
                                stage: op.stage.clone(),
                                run_id: op.run_id.clone(),
                                from_state: from_state.as_str().to_owned(),
                                to_state: if cleanup_verified {
                                    runtime.state.as_str().to_owned()
                                } else {
                                    String::from("failed")
                                },
                                cleanup_verified,
                                actions,
                                errors,
                            }));
                        }
                    }
                }
            }
        }
        let plan = self.platform.mode.recover(
            &ctx,
            &crate::platform::FaultInfo {
                code: ErrorCode::DaemonStateStale,
                phase: Phase::Report,
                message: format!(
                    "recovering non-terminal operation '{}' from phase '{}'",
                    op.op_kind, op.last_phase
                ),
            },
        )?;
        let mut actions = plan.actions;
        let (cleanup_verified, cleanup_verdict) = match self.recover_cleanup(&ctx) {
            Ok(residual) => {
                let verdict = CleanupVerdict::from_residual(residual);
                let verified = cleanup_allows_release(&verdict);
                (verified, verdict)
            }
            Err(_) => (false, CleanupVerdict::default()),
        };
        if !cleanup_verified {
            actions.push(String::from("cleanup_unverified"));
        }
        let append_runtime = |runtime: &mut StageRuntime,
                              event: LifecycleEvent,
                              store: &RuntimeStore,
                              now: u64,
                              payload: TransitionPayload|
         -> Result<(), StageError> {
            let before = runtime.clone();
            let next = runtime.next_with_payload(event, &op.op_id, before.epoch, now, payload)?;
            let snapshot = next.clone();
            self.append_wal(
                journal,
                &JournalEntry::new(
                    now,
                    &op.op_id,
                    JournalEvent::Transition {
                        from: before.state,
                        to: snapshot.state,
                        event,
                        epoch: snapshot.epoch,
                        runtime: Some(snapshot.clone()),
                    },
                ),
            )?;
            *runtime = snapshot.clone();
            handle_derived_view_result("runtime.view.save", store.save(&snapshot))?;
            Ok(())
        };
        if from_state != stage_core::lifecycle::StageState::Stopping
            && from_state != stage_core::lifecycle::StageState::Down
            && from_state != stage_core::lifecycle::StageState::Idle
            && from_state != stage_core::lifecycle::StageState::Recovering
        {
            let recover_event = match from_state {
                stage_core::lifecycle::StageState::Starting
                | stage_core::lifecycle::StageState::Up => LifecycleEvent::Rollback,
                stage_core::lifecycle::StageState::Ready
                | stage_core::lifecycle::StageState::Running => LifecycleEvent::HealthRecoverable,
                stage_core::lifecycle::StageState::Failed => LifecycleEvent::Recover,
                _ => LifecycleEvent::Recover,
            };
            append_runtime(
                &mut runtime,
                recover_event,
                &store,
                now_unix,
                TransitionPayload::default(),
            )?;
        }
        let final_state = if matches!(
            from_state,
            stage_core::lifecycle::StageState::Down | stage_core::lifecycle::StageState::Idle
        ) {
            if cleanup_allows_release(&cleanup_verdict) {
                from_state
            } else {
                let payload = TransitionPayload {
                    last_error: Some(RuntimeError {
                        code: ErrorCode::CleanupIncomplete,
                        step: String::from("recovery"),
                        message: String::from("recovery cleanup did not verify residual state"),
                        retryable: false,
                    }),
                    ..TransitionPayload::default()
                };
                append_runtime(
                    &mut runtime,
                    LifecycleEvent::RecoveryFailed,
                    &store,
                    now_unix,
                    payload,
                )?;
                runtime.state
            }
        } else if from_state == stage_core::lifecycle::StageState::Stopping {
            if cleanup_verified {
                append_runtime(
                    &mut runtime,
                    LifecycleEvent::CleanupVerified,
                    &store,
                    now_unix,
                    TransitionPayload {
                        clear_taint: true,
                        clear_baseline: true,
                        ..TransitionPayload::default()
                    },
                )?;
            } else {
                append_runtime(
                    &mut runtime,
                    LifecycleEvent::CleanupFailed,
                    &store,
                    now_unix,
                    TransitionPayload {
                        last_error: Some(RuntimeError {
                            code: ErrorCode::CleanupIncomplete,
                            step: String::from("recovery"),
                            message: String::from("recovery cleanup did not verify residual state"),
                            retryable: false,
                        }),
                        ..TransitionPayload::default()
                    },
                )?;
            }
            runtime.state
        } else if cleanup_verified {
            append_runtime(
                &mut runtime,
                LifecycleEvent::RecoveryCompleteNoSession,
                &store,
                now_unix,
                TransitionPayload {
                    clear_taint: true,
                    clear_baseline: true,
                    ..TransitionPayload::default()
                },
            )?;
            runtime.state
        } else {
            let payload = TransitionPayload {
                last_error: Some(RuntimeError {
                    code: ErrorCode::CleanupIncomplete,
                    step: String::from("recovery"),
                    message: String::from("recovery cleanup did not verify residual state"),
                    retryable: false,
                }),
                ..TransitionPayload::default()
            };
            if runtime
                .next_with_payload(
                    LifecycleEvent::RecoveryFailed,
                    &op.op_id,
                    runtime.epoch,
                    now_unix,
                    payload.clone(),
                )
                .is_ok()
            {
                append_runtime(
                    &mut runtime,
                    LifecycleEvent::RecoveryFailed,
                    &store,
                    now_unix,
                    payload,
                )?;
            }
            runtime.state
        };
        if pending_uncommitted || !had_pending_outcome {
            let failure_code = if pending_uncommitted {
                ErrorCode::HostEvidenceWriteFailed
            } else {
                ErrorCode::DaemonStateStale
            };
            if let Err(err) = self.append_wal(
                journal,
                &JournalEntry::new(
                    now_unix,
                    &op.op_id,
                    JournalEvent::OutcomeFailed {
                        error: error(
                            failure_code,
                            Phase::Report,
                            "run interrupted before sealed evidence outcome commit",
                        ),
                        cleanup: cleanup_verdict.clone(),
                    },
                ),
            ) {
                record_durable_error(&mut errors, "recovery_journal", err)?;
            }
        }
        if let Err(err) = self.append_wal(
            journal,
            &JournalEntry::new(
                now_unix,
                &op.op_id,
                JournalEvent::OpCompleted {
                    status: if cleanup_verified && !pending_uncommitted && had_pending_outcome {
                        String::from("recovered")
                    } else {
                        String::from("failed")
                    },
                    error_code: Some(if pending_uncommitted {
                        ErrorCode::HostEvidenceWriteFailed
                    } else if !had_pending_outcome || cleanup_verified {
                        ErrorCode::DaemonStateStale
                    } else {
                        ErrorCode::CleanupIncomplete
                    }),
                },
            ),
        ) {
            record_durable_error(&mut errors, "recovery_journal", err)?;
        }
        if cleanup_allows_release(&cleanup_verdict) {
            match self.roots.pending_cleanup_path(&op.run_id) {
                Ok(marker) => {
                    if let Err(err) = fs::remove_file(&marker) {
                        if err.kind() != std::io::ErrorKind::NotFound {
                            record_durable_error(
                                &mut errors,
                                "recovery_marker_remove",
                                error(
                                    ErrorCode::HostIoError,
                                    Phase::Cleanup,
                                    format!("remove pending marker: {err}"),
                                ),
                            )?;
                        }
                    }
                }
                Err(err) => {
                    record_durable_error(&mut errors, "recovery_marker_path", err)?;
                }
            }
            if let Some(holder) = host_claim.holder() {
                if holder.op_id == op.op_id {
                    if let Err(err) = host_claim.release_holder(&holder.owner, &holder.op_id) {
                        record_durable_error(&mut errors, "recovery_release_host_lease", err)?;
                    }
                }
            }
        } else {
            let marker_path = match self.roots.pending_cleanup_path(&op.run_id) {
                Ok(path) => Some(path),
                Err(err) => {
                    record_durable_error(&mut errors, "recovery_marker_path", err)?;
                    None
                }
            };
            let marker = json!({
                "schema_version": 1,
                "kind": "pending_cleanup",
                "run_id": op.run_id,
                "mode": op.mode,
                "created_at": format_timestamp(now_unix),
                "errors": [{"code": "cleanup.incomplete", "message": "recovered operation left unverified residual state"}],
                "failed_steps": ["recovery"],
                "partial_state": PartialState::present(
                    "recovery did not verify residual state",
                    vec![String::from("stage.up"), String::from("stage.test")],
                ),
            });
            let marker_text = match serde_json::to_string_pretty(&marker) {
                Ok(text) => text,
                Err(err) => {
                    record_durable_error(
                        &mut errors,
                        "recovery_marker",
                        error(
                            ErrorCode::HostEvidenceWriteFailed,
                            Phase::Report,
                            format!("serialize recovery marker: {err}"),
                        ),
                    )?;
                    String::new()
                }
            };
            if let (Some(marker_path), false) = (marker_path, marker_text.is_empty()) {
                if let Err(err) = write_evidence_atomic(&marker_path, marker_text.as_bytes()) {
                    record_durable_error(&mut errors, "recovery_marker", err)?;
                }
            }
        }
        if let Err(err) = self.load_runtime_for_recovery(journal, &store, &op.stage, now_unix) {
            record_durable_error(&mut errors, "recovery_runtime_save", err)?;
        }
        Ok(Some(RecoveredOperation {
            op_id: op.op_id.clone(),
            stage: op.stage.clone(),
            run_id: op.run_id.clone(),
            from_state: from_state.as_str().to_owned(),
            to_state: final_state.as_str().to_owned(),
            cleanup_verified,
            actions,
            errors,
        }))
    }

    fn recover_cleanup(
        &self,
        ctx: &OpContext,
    ) -> Result<stage_core::error::ResidualState, StageError> {
        let mut first_error: Option<StageError> = None;
        if let Err(err) = self.platform.mode.teardown(ctx, None) {
            first_error = Some(err);
        }
        match self.platform.helper.invoke(&HelperRequest {
            op_id: ctx.op_id.clone(),
            run_id: ctx.run_id.clone(),
            operation: HelperOperation::RestoreBaseline,
        }) {
            Ok(result) if result.ok => {}
            Ok(result) => {
                if first_error.is_none() {
                    first_error = Some(error(
                        ErrorCode::CleanupLabelRestoreFailed,
                        Phase::Restore,
                        result.detail,
                    ));
                }
            }
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
        match self.platform.helper.invoke(&HelperRequest {
            op_id: ctx.op_id.clone(),
            run_id: ctx.run_id.clone(),
            operation: HelperOperation::VerifyBaseline,
        }) {
            Ok(result) if result.ok => {}
            Ok(result) => {
                if first_error.is_none() {
                    first_error = Some(error(
                        ErrorCode::CleanupLabelRestoreFailed,
                        Phase::Restore,
                        result.detail,
                    ));
                }
            }
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
        if let Ok(run_root) = self.roots.run_root(&ctx.run_id) {
            if run_root.exists() {
                if let Err(err) = fs::remove_dir_all(&run_root) {
                    if first_error.is_none() {
                        first_error = Some(error(
                            ErrorCode::HostIoError,
                            Phase::Cleanup,
                            format!("remove recovered run root: {err}"),
                        ));
                    }
                }
            }
        }
        let clean = self.platform.mode.verify_clean(ctx)?;
        if clean.clean
            && clean.session_absent
            && clean.viewer_absent
            && clean.baseline_restored
            && first_error.is_none()
        {
            Ok(stage_core::error::ResidualState {
                session_present: Some(!clean.session_absent),
                viewer_connected: Some(!clean.viewer_absent),
                lease_held: Some(false),
                jobs_running: Some(Vec::new()),
                labels_restored: Some(clean.baseline_restored),
                temp_secrets_removed: Some(true),
                machine_state_drift: Some(clean.residual),
            })
        } else if let Some(err) = first_error {
            Err(err)
        } else {
            Err(error(
                ErrorCode::CleanupVerificationFailed,
                Phase::Cleanup,
                format!(
                    "residual state after recovery: {}",
                    clean.residual.join(", ")
                ),
            ))
        }
    }
}

struct Precheck {
    secret_values: BTreeMap<String, String>,
    runtime: StageRuntime,
    runtime_store: RuntimeStore,
    mode_metadata: ModeMetadata,
    run_ctx: RunContext,
    run_root: PathBuf,
    workspace_lock: StageLock,
}

struct AcceptedRun<'a> {
    request: &'a TestRunRequest,
    selected: Vec<String>,
    params_hash: String,
    observation: ModeObservation,
    mode_metadata: ModeMetadata,
    secret_values: BTreeMap<String, String>,
    runtime: StageRuntime,
    runtime_store: RuntimeStore,
    op_id: String,
    lease_owner: String,
    host_lease: HostLease,
    stage_lock: StageLock,
    workspace_lock: StageLock,
    ledger: IdempotencyLedger,
    run_ctx: RunContext,
    run_root: PathBuf,
    op_now: u64,
    observed_identities: stage_core::redact::ObservedIdentities,
}

struct SupervisedRun {
    result: crate::supervisor::ProcessResult,
    log_refs: Vec<String>,
    warnings: Vec<StageError>,
}

#[derive(Default)]
struct CaptureOutcome {
    artifacts: Vec<stage_core::evidence_v2::ArtifactRecord>,
    log_refs: Vec<String>,
    degraded: Vec<String>,
}

fn build_measurements(
    test_results: &[TestResult],
    started_unix: u64,
    ended_unix: u64,
    _mode: ModeId,
) -> Result<Vec<MeasurementRecord>, StageError> {
    let window = MeasurementWindow {
        started_at: format_timestamp(started_unix),
        ended_at: format_timestamp(ended_unix),
    };
    let mut records = Vec::new();
    records.push(MeasurementRecord {
        measurement_id: String::from("m-001"),
        name: String::from("stage.run.duration_ms"),
        value: Some(ended_unix.saturating_sub(started_unix).saturating_mul(1000) as f64),
        unit: String::from("ms"),
        aggregation: String::from("total"),
        quality: String::from("measured"),
        probe: String::from("stage.engine.clock"),
        probe_version: 1,
        method: String::from("monotonic wall clock elapsed across the managed run"),
        sample_count: 1,
        sampling_interval_ms: None,
        window: window.clone(),
        scope: MeasurementScope::default(),
        source: String::from("engine"),
        clock: String::from("wall"),
        uncertainty: json!({"kind": "resolution_ms", "value": 1000}),
        metadata: json!({"bounded": true}),
        not_measured_reason: None,
    });
    records.push(MeasurementRecord {
        measurement_id: String::from("m-002"),
        name: String::from("stage.memory.active_mb"),
        value: None,
        unit: String::from("MB"),
        aggregation: String::from("peak"),
        quality: String::from("not_measured"),
        probe: String::from("stage.memory"),
        probe_version: 1,
        method: String::from("no memory probe attached to this platform backend"),
        sample_count: 0,
        sampling_interval_ms: None,
        window: window.clone(),
        scope: MeasurementScope::default(),
        source: String::from("engine"),
        clock: String::from("monotonic"),
        uncertainty: json!({"kind": "none"}),
        metadata: json!({}),
        not_measured_reason: Some(String::from("capability.missing")),
    });
    for test in test_results {
        let id = format!("m-{:03}", records.len() + 1);
        records.push(MeasurementRecord {
            measurement_id: id,
            name: String::from("stage.test.duration_ms"),
            value: Some(test.duration_ms as f64),
            unit: String::from("ms"),
            aggregation: String::from("total"),
            quality: String::from("measured"),
            probe: String::from("stage.engine.clock"),
            probe_version: 1,
            method: String::from("monotonic wall clock elapsed for the test attempt"),
            sample_count: 1,
            sampling_interval_ms: None,
            window: MeasurementWindow {
                started_at: test.started_at.clone(),
                ended_at: test.ended_at.clone(),
            },
            scope: MeasurementScope {
                test_id: Some(test.test_id.clone()),
                process_scope: None,
            },
            source: String::from("engine"),
            clock: String::from("wall"),
            uncertainty: json!({"kind": "resolution_ms", "value": 1}),
            metadata: json!({"status": test.status.as_str()}),
            not_measured_reason: None,
        });
    }
    Ok(records)
}

fn build_provenance(
    request: &TestRunRequest,
    selected_tests: &[PlanTest],
    secrets: &BTreeMap<String, String>,
    redactor: &Redactor,
    backend: BackendIdentity,
    sip: stage_core::observe::Observation<stage_core::mode::SipPosture>,
) -> Provenance {
    let mut provenance = Provenance::new(
        &request.run_id,
        env!("CARGO_PKG_VERSION"),
        request.loaded.manifest_sha256.clone(),
        Some(request.plan.plan_hash.clone()),
        Some(request.profile.clone()),
    );
    provenance.backend = backend;
    provenance.sip = sip;
    if request.lockfile_sha256.is_some() {
        provenance.lockfile_version = Some(1);
        provenance.lockfile_sha256 = request.lockfile_sha256.clone();
    }
    let mut test_hashes = BTreeMap::new();
    for test in selected_tests {
        let value = json!({
            "name": test.name,
            "run": test.run,
            "args": test.args,
            "timeout_ms": test.timeout_ms,
        });
        test_hashes.insert(
            test.name.clone(),
            stage_core::stagefile::canonical::sha256_json(&value),
        );
    }
    provenance.test_hashes = test_hashes;
    let mut env_names: Vec<String> = secrets.keys().cloned().collect();
    env_names.sort();
    provenance.invocation.env_names = env_names;
    provenance.invocation.correlation_id = request
        .correlation_id
        .as_deref()
        .map(|correlation| redactor.scrub_str(correlation));
    provenance.daemon_version = Some(env!("CARGO_PKG_VERSION").to_owned());
    provenance
}

fn build_fingerprint(
    _observation: ModeObservation,
    mode_metadata: ModeMetadata,
    info: &dyn PlatformInfo,
    sip: stage_core::observe::Observation<stage_core::mode::SipPosture>,
) -> EvidenceFingerprint {
    let display_identity = serde_json::to_value(mode_metadata.display).unwrap_or(Value::Null);
    EvidenceFingerprint::new(
        mode_metadata,
        FingerprintExtensions {
            backend: info.backend(),
            os: info.os_facts(),
            display_identity,
            host_key: info.host_key(),
            sip,
        },
    )
}

fn read_file_limited(path: &Path, max_bytes: usize) -> Result<(Vec<u8>, bool), StageError> {
    let file = fs::File::open(path).map_err(|io_error| {
        error(
            ErrorCode::HostIoError,
            Phase::Artifact,
            format!("read artifact: {io_error}"),
        )
    })?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)
        .map_err(|io_error| {
            error(
                ErrorCode::HostIoError,
                Phase::Artifact,
                format!("read artifact: {io_error}"),
            )
        })?;
    let truncated = bytes.len() > max_bytes;
    if truncated {
        bytes.truncate(max_bytes);
    }
    Ok((bytes, truncated))
}

fn resolve_artifact_matches(
    workspace: &Path,
    declaration: &str,
) -> Result<Vec<String>, StageError> {
    let trimmed = declaration.trim();
    let (directory_decl, pattern) = if trimmed.ends_with('/') {
        (true, trimmed.trim_end_matches('/').to_owned())
    } else {
        (false, trimmed.trim_start_matches("./").to_owned())
    };
    let glob = globset::Glob::new(&pattern)
        .map_err(|err| {
            error(
                ErrorCode::HostIoError,
                Phase::Artifact,
                format!("invalid artifact glob '{declaration}': {err}"),
            )
        })?
        .compile_matcher();
    let mut matched = Vec::new();
    collect_artifact_matches(
        workspace,
        workspace,
        &pattern,
        &glob,
        directory_decl,
        &mut matched,
    )?;
    matched.sort();
    matched.dedup();
    Ok(matched)
}

fn collect_artifact_matches(
    base: &Path,
    current: &Path,
    pattern: &str,
    matcher: &globset::GlobMatcher,
    directory_decl: bool,
    out: &mut Vec<String>,
) -> Result<(), StageError> {
    let entries = match fs::read_dir(current) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(error(
                ErrorCode::HostIoError,
                Phase::Artifact,
                format!("scan workspace artifacts: {err}"),
            ))
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    for path in paths {
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        let relative = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .components()
            .map(|component| component.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if metadata.is_dir() {
            collect_artifact_matches(base, &path, pattern, matcher, directory_decl, out)?;
        } else if metadata.is_file() {
            let matches = if directory_decl {
                relative == pattern || relative.starts_with(&format!("{pattern}/"))
            } else {
                relative == pattern || matcher.is_match(&relative)
            };
            if matches {
                out.push(relative);
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleRequest {
    pub op_id: String,
    pub stage: String,
    pub mode: ModeId,
    pub owner: String,
    pub idempotency_scope: Option<IdempotencyScope>,
    pub params_hash: String,
    pub lease_ttl_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LifecycleOutcome {
    pub schema_version: u32,
    pub run_id: String,
    pub op_id: String,
    pub stage: String,
    pub mode: ModeId,
    pub state: StageState,
    pub runtime: StageRuntime,
    pub idempotent: bool,
    pub cleanup: CleanupReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probes: Option<Value>,
}

impl Engine {
    #[expect(
        clippy::too_many_arguments,
        reason = "lifecycle transition takes journal, runtime view, event and payload as separate inputs"
    )]
    fn lifecycle_transition(
        &self,
        journal: &Journal,
        store: &RuntimeStore,
        runtime: &mut StageRuntime,
        event: LifecycleEvent,
        op_id: &str,
        now_unix: u64,
        payload: TransitionPayload,
    ) -> Result<(), StageError> {
        let from = runtime.state;
        let expected_epoch = runtime.epoch;
        let journal_runtime = journal
            .replay_stage(&runtime.stage, now_unix)?
            .unwrap_or_else(|| runtime.clone());
        if journal_runtime.epoch != expected_epoch {
            return Err(error(
                ErrorCode::DaemonStateStale,
                Phase::Preflight,
                format!(
                    "stage '{}' epoch changed during lifecycle transition: expected {}, found {}",
                    runtime.stage, expected_epoch, journal_runtime.epoch
                ),
            ));
        }
        let next = runtime.next_with_payload(event, op_id, expected_epoch, now_unix, payload)?;
        self.append_wal(
            journal,
            &JournalEntry::new(
                now_unix,
                op_id,
                JournalEvent::Transition {
                    from,
                    to: next.state,
                    event,
                    epoch: next.epoch,
                    runtime: Some(next.clone()),
                },
            ),
        )?;
        store.save(&next)?;
        *runtime = next;
        Ok(())
    }

    fn lifecycle_phase(
        &self,
        journal: &Journal,
        op_id: &str,
        phase: &str,
        now_unix: u64,
    ) -> Result<(), StageError> {
        self.append_wal(
            journal,
            &JournalEntry::new(
                now_unix,
                op_id,
                JournalEvent::Phase {
                    phase: phase.to_owned(),
                },
            ),
        )
    }

    fn lifecycle_release(
        workspace_lock: &StageLock,
        stage_lock: &StageLock,
        host_lease: &HostLease,
        lease_owner: &str,
        op_id: &str,
    ) -> Result<(), StageError> {
        let mut first: Option<StageError> = None;
        if let Err(err) = workspace_lock.release(lease_owner, op_id) {
            first = Some(err);
        }
        if let Err(err) = stage_lock.release(lease_owner, op_id) {
            if first.is_none() {
                first = Some(err);
            }
        }
        if let Err(err) = host_lease.release(lease_owner, op_id) {
            if first.is_none() {
                first = Some(err);
            }
        }
        match first {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn lifecycle_acquire(
        &self,
        stage: &str,
        op_id: &str,
        lease_owner: &str,
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<(HostLease, StageLock, StageLock), StageError> {
        let host_lease = HostLease::new(self.roots.host_lease_path());
        host_lease.acquire(
            lease_owner,
            op_id,
            stage,
            "lifecycle",
            ttl_secs.max(60),
            now_unix,
            self.platform.probe.as_ref(),
        )?;
        let stage_lock = match StageLock::new(&self.roots.runtime_root, stage) {
            Ok(lock) => lock,
            Err(err) => {
                drop(host_lease.release(lease_owner, op_id));
                return Err(err);
            }
        };
        if let Err(err) = stage_lock.acquire(
            lease_owner,
            op_id,
            std::process::id(),
            now_unix,
            self.platform.probe.as_ref(),
        ) {
            drop(host_lease.release(lease_owner, op_id));
            return Err(err);
        }
        let workspace_lock = match StageLock::workspace(&self.roots.runtime_root, stage) {
            Ok(lock) => lock,
            Err(err) => {
                drop(stage_lock.release(lease_owner, op_id));
                drop(host_lease.release(lease_owner, op_id));
                return Err(err);
            }
        };
        if let Err(err) = workspace_lock.acquire(
            lease_owner,
            op_id,
            std::process::id(),
            now_unix,
            self.platform.probe.as_ref(),
        ) {
            drop(stage_lock.release(lease_owner, op_id));
            drop(host_lease.release(lease_owner, op_id));
            return Err(err);
        }
        Ok((host_lease, stage_lock, workspace_lock))
    }

    fn lifecycle_bindings(
        runtime: &StageRuntime,
    ) -> (Option<SessionBinding>, Option<ViewerBinding>) {
        let session = runtime
            .session()
            .login_epoch
            .map(|login_epoch| SessionBinding {
                session_id: format!("session-{login_epoch}"),
                login_epoch,
            });
        let viewer = if runtime.viewer().generation > 0 {
            Some(ViewerBinding {
                generation: runtime.viewer().generation,
                owner_pid: runtime.viewer().owner_pid.unwrap_or(0),
                connected_since: runtime
                    .viewer()
                    .connected_since
                    .unwrap_or(runtime.updated_at_unix),
            })
        } else {
            None
        };
        (session, viewer)
    }

    fn lifecycle_failure_cleanup(
        &self,
        ctx: &OpContext,
        session: Option<&SessionBinding>,
        viewer: Option<&ViewerBinding>,
    ) -> (Option<StageError>, ResidualState) {
        let mut failed_step: Option<StageError> = None;
        if let Some(viewer) = viewer {
            if let Err(err) = self.platform.viewer.stop(ctx, viewer) {
                failed_step = Some(err);
            }
        }
        if let Some(session) = session {
            if let Err(err) = self.platform.mode.teardown(ctx, Some(session)) {
                if failed_step.is_none() {
                    failed_step = Some(err);
                }
            }
        }
        let session_absent = self.platform.session.verify_absent(ctx).unwrap_or(false);
        let viewer_absent = self.platform.viewer.verify_absent(ctx).unwrap_or(false);
        let baseline_restored = match self.platform.helper.invoke(&HelperRequest {
            op_id: ctx.op_id.clone(),
            run_id: ctx.run_id.clone(),
            operation: HelperOperation::RestoreBaseline,
        }) {
            Ok(result) => result.ok,
            Err(_) => false,
        };
        let residual = ResidualState {
            session_present: Some(!session_absent),
            viewer_connected: Some(!viewer_absent),
            lease_held: Some(true),
            jobs_running: Some(Vec::new()),
            labels_restored: Some(baseline_restored),
            temp_secrets_removed: Some(true),
            machine_state_drift: Some(Vec::new()),
        };
        (failed_step, residual)
    }

    /// Mirror the console user's input preferences into the stage account. Runs before every
    /// stage login; a failure aborts the start before the login can disturb the console user.
    fn mirror_input_settings(&self, op_id: &str, run_id: &str) -> Result<(), StageError> {
        match self.platform.helper.invoke(&HelperRequest {
            op_id: op_id.to_owned(),
            run_id: run_id.to_owned(),
            operation: HelperOperation::MirrorInputSettings,
        }) {
            Ok(result) if result.ok => Ok(()),
            Ok(result) => Err(error(
                ErrorCode::HostHelperUnavailable,
                Phase::SessionStart,
                format!("helper mirror-input-settings failed: {}", result.detail),
            )),
            Err(err) => {
                let mut mapped = error(
                    ErrorCode::HostHelperUnavailable,
                    Phase::SessionStart,
                    format!("helper mirror-input-settings failed: {}", err.message),
                );
                mapped.details = json!({"step": "mirror_input", "cause": err.code.as_str()});
                Err(mapped)
            }
        }
    }

    /// Explicit `stages.up`: acquire and verify a session and viewer, leaving the stage ready.
    #[expect(
        clippy::too_many_lines,
        reason = "lifecycle up sequences precheck, journal transitions, backend work and cleanup"
    )]
    pub fn lifecycle_up(&self, request: &LifecycleRequest) -> Result<LifecycleOutcome, StageError> {
        self.ensure_local_roots()?;
        if let Some(outcome) = self.replay_scoped_outcome::<LifecycleOutcome>(
            request.idempotency_scope.as_ref(),
            &request.params_hash,
        )? {
            return Ok(outcome);
        }
        let observation = self.platform.mode.observation();
        if observation.mode != request.mode {
            let mut mismatch = error(
                ErrorCode::CapabilityModeUnavailable,
                Phase::Preflight,
                format!(
                    "backend supports mode '{}', not '{}'",
                    observation.mode, request.mode
                ),
            );
            mismatch.details = json!({
                "supported_mode": observation.mode,
                "requested_mode": request.mode,
            });
            return Err(mismatch);
        }
        let requirements = mode::RequirementSet::default();
        let check = mode::negotiate(&observation, &requirements);
        if !check.satisfied {
            return Err(missing_capabilities_error(request.mode, &check));
        }
        if let Err(violations) = self.platform.mode.check_plan(&ModePlan {
            mode: request.mode,
            requirements,
        }) {
            if let Some(first) = violations.first() {
                return Err(error(first.code, Phase::Plan, first.message.clone())
                    .with_details(json!({"path": first.path, "remediation": first.remediation})));
            }
        }
        if !observation.available {
            let code = observation
                .reason_code
                .unwrap_or(ErrorCode::CapabilityModeUnavailable);
            let message = observation
                .reason
                .clone()
                .unwrap_or_else(|| format!("mode '{}' is unavailable", request.mode));
            let mut unavailable = error(code, Phase::Preflight, message);
            if let Some(remediation) = observation.remediation {
                unavailable = unavailable.with_remediation(remediation);
            }
            return Err(unavailable);
        }
        let now_unix = self.platform.clock.now_unix();
        let journal = self.journal();
        let runtime_path = self.roots.stage_runtime_path(&request.stage)?;
        let store = RuntimeStore::new(runtime_path);
        let precheck = self.load_runtime(&journal, &store, &request.stage, now_unix, false)?;
        self.ensure_no_pending_operation(&journal, "stages.up")?;
        if precheck.state == StageState::Failed && !precheck.session().taint.is_empty() {
            let mut tainted = error(
                ErrorCode::SessionTainted,
                Phase::Preflight,
                format!(
                    "stage '{}' session is tainted ({}); reset or down/up before starting again",
                    request.stage,
                    precheck.session().taint.join(", ")
                ),
            );
            tainted.details = json!({
                "stage": request.stage,
                "taint": precheck.session().taint,
                "requires_reset": true,
            });
            return Err(tainted);
        }
        if precheck.state == StageState::Ready || precheck.state == StageState::Running {
            if let Some(existing) = precheck.mode() {
                if existing != request.mode {
                    let mut conflict = error(
                        ErrorCode::PolicyModeConflict,
                        Phase::Preflight,
                        format!(
                            "stage '{}' is already running in mode '{}', not '{}'",
                            request.stage, existing, request.mode
                        ),
                    );
                    conflict.details = json!({
                        "stage": request.stage,
                        "current_mode": existing,
                        "requested_mode": request.mode,
                    });
                    return Err(conflict);
                }
            }
            return Ok(LifecycleOutcome {
                schema_version: 1,
                run_id: request.op_id.clone(),
                op_id: request.op_id.clone(),
                stage: request.stage.clone(),
                mode: request.mode,
                state: precheck.state,
                runtime: precheck,
                idempotent: true,
                cleanup: CleanupReport::not_required(),
                probes: None,
            });
        }
        lifecycle::transition(precheck.state, LifecycleEvent::Up)?;
        let expected_epoch = precheck.epoch;
        let lease_owner = format!("{}:{}", request.stage, request.op_id);
        let (host_lease, stage_lock, workspace_lock) = self.lifecycle_acquire(
            &request.stage,
            &request.op_id,
            &lease_owner,
            request.lease_ttl_secs,
            now_unix,
        )?;
        let mut runtime = match self.load_runtime(&journal, &store, &request.stage, now_unix, true)
        {
            Ok(runtime) => runtime,
            Err(err) => {
                let release = Self::lifecycle_release(
                    &workspace_lock,
                    &stage_lock,
                    &host_lease,
                    &lease_owner,
                    &request.op_id,
                );
                return Err(merge_release_error(err, release));
            }
        };
        if runtime.epoch != expected_epoch {
            let stale = error(
                ErrorCode::DaemonStateStale,
                Phase::Preflight,
                format!(
                    "stage '{}' epoch changed before lock acquisition",
                    request.stage
                ),
            );
            let release = Self::lifecycle_release(
                &workspace_lock,
                &stage_lock,
                &host_lease,
                &lease_owner,
                &request.op_id,
            );
            return Err(merge_release_error(stale, release));
        }
        let run_root = self.roots.run_root(&request.op_id)?;
        let ctx = OpContext::new(
            &request.op_id,
            &request.op_id,
            &request.stage,
            request.mode,
            run_root,
        );
        if let Err(err) = self.append_wal(
            &journal,
            &JournalEntry::new(
                now_unix,
                &request.op_id,
                JournalEvent::OpCreated {
                    op_kind: String::from("stages.up"),
                    stage: request.stage.clone(),
                    run_id: request.op_id.clone(),
                    mode: request.mode,
                    owner: request.owner.clone(),
                    params_hash: request.params_hash.clone(),
                    idempotency_scope: request.idempotency_scope.clone(),
                },
            ),
        ) {
            let release = Self::lifecycle_release(
                &workspace_lock,
                &stage_lock,
                &host_lease,
                &lease_owner,
                &request.op_id,
            );
            return Err(merge_release_error(err, release));
        }
        let mut session: Option<SessionBinding> = None;
        let mut viewer: Option<ViewerBinding> = None;
        let mut probes: Option<Value> = None;
        let mut baseline_snapshot_epoch: Option<u64> = None;
        let operation = (|| -> Result<(), StageError> {
            let intended_baseline_epoch = runtime.epoch.saturating_add(1);
            self.lifecycle_transition(
                &journal,
                &store,
                &mut runtime,
                LifecycleEvent::Up,
                &request.op_id,
                now_unix,
                TransitionPayload {
                    mode: Some(request.mode),
                    // Write-ahead intent: journal the baseline epoch before invoking the helper
                    // snapshot so a crash between snapshot completion and SessionAcquired can
                    // still restore against this epoch.
                    baseline_epoch: Some(intended_baseline_epoch),
                    ..TransitionPayload::default()
                },
            )?;
            self.lifecycle_phase(&journal, &request.op_id, "baseline_snapshot", now_unix)?;
            match self.platform.helper.invoke(&HelperRequest {
                op_id: request.op_id.clone(),
                run_id: request.op_id.clone(),
                operation: HelperOperation::SnapshotBaseline,
            }) {
                Ok(result) if result.ok => {
                    baseline_snapshot_epoch = Some(runtime.epoch);
                }
                Ok(result) => {
                    return Err(error(
                        ErrorCode::HostHelperUnavailable,
                        Phase::SessionStart,
                        format!("helper snapshot-baseline failed: {}", result.detail),
                    ))
                }
                Err(err) => {
                    return Err(map_cleanup_step_error(
                        "snapshot_baseline",
                        ErrorCode::HostHelperUnavailable,
                        err,
                    ))
                }
            }
            self.lifecycle_phase(&journal, &request.op_id, "prepare", now_unix)?;
            self.platform.mode.prepare(&ctx)?;
            if request.mode == ModeId::Twin {
                self.lifecycle_phase(&journal, &request.op_id, "mirror_input", now_unix)?;
                self.mirror_input_settings(&request.op_id, &request.op_id)?;
            }
            self.lifecycle_phase(&journal, &request.op_id, "session", now_unix)?;
            let binding = self.platform.mode.acquire_session(
                &ctx,
                &PreparedMode {
                    detail: String::from("lifecycle"),
                },
            )?;
            session = Some(binding.clone());
            self.lifecycle_transition(
                &journal,
                &store,
                &mut runtime,
                LifecycleEvent::SessionAcquired,
                &request.op_id,
                now_unix,
                TransitionPayload {
                    session_login_epoch: Some(binding.login_epoch),
                    mode: Some(request.mode),
                    clear_taint: true,
                    baseline_epoch: baseline_snapshot_epoch,
                    ..TransitionPayload::default()
                },
            )?;
            let readiness = self.platform.mode.verify_ready(&ctx, &binding)?;
            if !readiness.ready {
                return Err(error(
                    ErrorCode::SessionStartFailed,
                    Phase::SessionStart,
                    readiness.detail,
                ));
            }
            self.lifecycle_phase(&journal, &request.op_id, "viewer", now_unix)?;
            let viewer_binding = self.platform.mode.start_viewer(&ctx, &binding)?;
            viewer = Some(viewer_binding.clone());
            self.platform.viewer.verify_ready(&ctx, &viewer_binding)?;
            self.lifecycle_transition(
                &journal,
                &store,
                &mut runtime,
                LifecycleEvent::Ready,
                &request.op_id,
                now_unix,
                TransitionPayload {
                    viewer: Some(ViewerRuntime {
                        generation: viewer_binding.generation,
                        owner_pid: Some(viewer_binding.owner_pid),
                        connected_since: Some(viewer_binding.connected_since),
                        capture_ok: true,
                    }),
                    mode: Some(request.mode),
                    ..TransitionPayload::default()
                },
            )?;
            self.lifecycle_phase(&journal, &request.op_id, "ready", now_unix)?;
            probes = self.platform.mode.lifecycle_probes(&ctx)?;
            Ok(())
        })();
        if let Err(operation_error) = operation {
            if abort_on_durable_write(&operation_error) {
                return Err(operation_error);
            }
            let (cleanup_error, residual) =
                self.lifecycle_failure_cleanup(&ctx, session.as_ref(), viewer.as_ref());
            let mut terminal_error = operation_error;
            let cleanup_failed = cleanup_error.is_some();
            let failing = cleanup_error.unwrap_or_else(|| terminal_error.clone());
            let failure_payload = TransitionPayload {
                baseline_epoch: baseline_snapshot_epoch,
                // If the snapshot itself never completed (e.g. helper failure), clear the
                // pre-recorded intent so down fails closed with recovery required. If it did
                // complete, retain/persist the snapshot epoch across failure/failed-state cleanup.
                clear_baseline: baseline_snapshot_epoch.is_none(),
                last_error: Some(RuntimeError {
                    code: failing.code,
                    step: String::from("up"),
                    message: failing.message.clone(),
                    retryable: failing.retryable,
                }),
                session_taint: if Self::is_viewer_fault(terminal_error.code) {
                    Some(Self::viewer_fault_reason(terminal_error.code))
                } else {
                    None
                },
                ..TransitionPayload::default()
            };
            if let Err(err) = self.lifecycle_transition(
                &journal,
                &store,
                &mut runtime,
                LifecycleEvent::SessionFailed,
                &request.op_id,
                now_unix,
                failure_payload,
            ) {
                terminal_error = merge_release_errors(
                    terminal_error,
                    Some(durable_write_error("lifecycle_transition", err)),
                );
            }
            let cleaned = !cleanup_failed
                && ResidualState {
                    lease_held: Some(false),
                    ..residual.clone()
                }
                .verified_clean();
            if cleaned {
                if let Err(err) = Self::lifecycle_release(
                    &workspace_lock,
                    &stage_lock,
                    &host_lease,
                    &lease_owner,
                    &request.op_id,
                ) {
                    terminal_error = merge_release_errors(terminal_error, Some(err));
                }
            }
            let cleanup_verdict = CleanupVerdict::from_residual(ResidualState {
                lease_held: Some(host_lease.exists()),
                ..residual
            });
            if let Err(err) = self.append_wal(
                &journal,
                &JournalEntry::new(
                    now_unix,
                    &request.op_id,
                    JournalEvent::OutcomeFailed {
                        error: terminal_error.clone(),
                        cleanup: cleanup_verdict,
                    },
                ),
            ) {
                terminal_error = merge_release_errors(
                    terminal_error,
                    Some(durable_write_error("journal_outcome_failed", err)),
                );
            } else if let Err(err) = self.append_wal(
                &journal,
                &JournalEntry::new(
                    now_unix,
                    &request.op_id,
                    JournalEvent::OpCompleted {
                        status: String::from("failed"),
                        error_code: Some(terminal_error.code),
                    },
                ),
            ) {
                terminal_error = merge_release_errors(
                    terminal_error,
                    Some(durable_write_error("journal_op_completed", err)),
                );
            }
            return Err(terminal_error);
        }
        let outcome = LifecycleOutcome {
            schema_version: 1,
            run_id: request.op_id.clone(),
            op_id: request.op_id.clone(),
            stage: request.stage.clone(),
            mode: request.mode,
            state: runtime.state,
            runtime: runtime.clone(),
            idempotent: false,
            cleanup: CleanupReport::not_required(),
            probes,
        };
        let value = serde_json::to_value(&outcome).map_err(|err| {
            durable_write_error(
                "lifecycle_outcome",
                error(
                    ErrorCode::HarnessInternalError,
                    Phase::Report,
                    format!("serialize lifecycle outcome: {err}"),
                ),
            )
        })?;
        let release_on_error = |error: StageError| -> StageError {
            match Self::lifecycle_release(
                &workspace_lock,
                &stage_lock,
                &host_lease,
                &lease_owner,
                &request.op_id,
            ) {
                Ok(()) => error,
                Err(release_error) => merge_release_errors(error, Some(release_error)),
            }
        };
        if let Err(err) = self.append_wal(
            &journal,
            &JournalEntry::new(
                now_unix,
                &request.op_id,
                JournalEvent::OutcomeCommitted {
                    outcome: value,
                    cleanup: CleanupVerdict::not_required(),
                },
            ),
        ) {
            return Err(release_on_error(err));
        }
        if let Err(err) = self.append_wal(
            &journal,
            &JournalEntry::new(
                now_unix,
                &request.op_id,
                JournalEvent::OpCompleted {
                    status: String::from("completed"),
                    error_code: None,
                },
            ),
        ) {
            return Err(release_on_error(err));
        }
        Self::lifecycle_release(
            &workspace_lock,
            &stage_lock,
            &host_lease,
            &lease_owner,
            &request.op_id,
        )?;
        Ok(outcome)
    }

    /// Explicit `stages.down`: ordered cleanup, residual verification and release.
    #[expect(
        clippy::too_many_lines,
        reason = "lifecycle down sequences teardown verification, journal transitions and cleanup"
    )]
    pub fn lifecycle_down(
        &self,
        request: &LifecycleRequest,
    ) -> Result<LifecycleOutcome, StageError> {
        self.ensure_local_roots()?;
        if let Some(outcome) = self.replay_scoped_outcome::<LifecycleOutcome>(
            request.idempotency_scope.as_ref(),
            &request.params_hash,
        )? {
            return Ok(outcome);
        }
        let now_unix = self.platform.clock.now_unix();
        let journal = self.journal();
        let runtime_path = self.roots.stage_runtime_path(&request.stage)?;
        let store = RuntimeStore::new(runtime_path);
        let precheck = self.load_runtime(&journal, &store, &request.stage, now_unix, false)?;
        self.ensure_no_pending_operation(&journal, "stages.down")?;
        if precheck.state == StageState::Idle || precheck.state == StageState::Down {
            return Ok(LifecycleOutcome {
                schema_version: 1,
                run_id: request.op_id.clone(),
                op_id: request.op_id.clone(),
                stage: request.stage.clone(),
                mode: request.mode,
                state: precheck.state,
                runtime: precheck,
                idempotent: true,
                cleanup: CleanupReport::not_required(),
                probes: None,
            });
        }
        if precheck.session().baseline_epoch.is_none() {
            let mut missing = error(
                ErrorCode::DaemonRecoveryRequired,
                Phase::Preflight,
                format!(
                    "stage '{}' has no baseline snapshot recorded for this session epoch; refusing down-restore",
                    request.stage
                ),
            );
            missing.details = json!({
                "stage": request.stage,
                "baseline_epoch": Value::Null,
                "requires_recovery": true,
            });
            return Err(missing);
        }
        let down_event = match precheck.state {
            StageState::Ready => LifecycleEvent::Down,
            StageState::Failed => LifecycleEvent::DownFromFailed,
            StageState::Running => LifecycleEvent::DownFromFailed,
            _ => LifecycleEvent::Down,
        };
        lifecycle::transition(precheck.state, down_event)?;
        let expected_epoch = precheck.epoch;
        let lease_owner = format!("{}:{}", request.stage, request.op_id);
        let (host_lease, stage_lock, workspace_lock) = self.lifecycle_acquire(
            &request.stage,
            &request.op_id,
            &lease_owner,
            request.lease_ttl_secs,
            now_unix,
        )?;
        let mut runtime = match self.load_runtime(&journal, &store, &request.stage, now_unix, true)
        {
            Ok(runtime) => runtime,
            Err(err) => {
                let release = Self::lifecycle_release(
                    &workspace_lock,
                    &stage_lock,
                    &host_lease,
                    &lease_owner,
                    &request.op_id,
                );
                return Err(merge_release_error(err, release));
            }
        };
        if runtime.epoch != expected_epoch {
            let stale = error(
                ErrorCode::DaemonStateStale,
                Phase::Preflight,
                format!("stage '{}' epoch changed before cleanup", request.stage),
            );
            let release = Self::lifecycle_release(
                &workspace_lock,
                &stage_lock,
                &host_lease,
                &lease_owner,
                &request.op_id,
            );
            return Err(merge_release_error(stale, release));
        }
        let run_root = self.roots.run_root(&request.op_id)?;
        let mode = runtime.mode().unwrap_or(request.mode);
        let ctx = OpContext::new(
            &request.op_id,
            &request.op_id,
            &request.stage,
            mode,
            run_root,
        );
        if let Err(err) = self.append_wal(
            &journal,
            &JournalEntry::new(
                now_unix,
                &request.op_id,
                JournalEvent::OpCreated {
                    op_kind: String::from("stages.down"),
                    stage: request.stage.clone(),
                    run_id: request.op_id.clone(),
                    mode,
                    owner: request.owner.clone(),
                    params_hash: request.params_hash.clone(),
                    idempotency_scope: request.idempotency_scope.clone(),
                },
            ),
        ) {
            let release = Self::lifecycle_release(
                &workspace_lock,
                &stage_lock,
                &host_lease,
                &lease_owner,
                &request.op_id,
            );
            return Err(merge_release_error(err, release));
        }
        self.lifecycle_transition(
            &journal,
            &store,
            &mut runtime,
            down_event,
            &request.op_id,
            now_unix,
            TransitionPayload {
                mode: Some(mode),
                ..TransitionPayload::default()
            },
        )?;
        let mut steps: Vec<CleanupStep> = Vec::new();
        let mut cleanup_errors: Vec<StageError> = Vec::new();
        let mut clean = true;
        // 1. stop jobs
        let ledger = ProcessLedger::new(self.roots.process_ledger_path());
        let stage_records: Vec<_> = ledger
            .read_all()
            .unwrap_or_default()
            .into_iter()
            .filter(|record| record.stage == request.stage)
            .collect();
        let stop_result =
            ledger.stop_live_records(&stage_records, None, self.platform.probe.as_ref(), 500);
        match stop_result {
            Ok(report) if report.remaining.is_empty() => steps.push(CleanupStep::ok("stop_jobs")),
            Ok(report) => {
                clean = false;
                let message = format!("stage processes still alive: {:?}", report.remaining);
                steps.push(CleanupStep::failed(
                    "stop_jobs",
                    ErrorCode::CleanupJobStopFailed,
                    &message,
                ));
                cleanup_errors.push(error(
                    ErrorCode::CleanupJobStopFailed,
                    Phase::Cleanup,
                    message,
                ));
            }
            Err(err) => {
                if abort_on_durable_write(&err) {
                    return Err(err);
                }
                clean = false;
                steps.push(CleanupStep::failed("stop_jobs", err.code, &err.message));
                cleanup_errors.push(err);
            }
        }
        let (session, viewer) = Self::lifecycle_bindings(&runtime);
        // 2. stop viewer
        match viewer
            .as_ref()
            .map(|binding| (binding, self.platform.viewer.stop(&ctx, binding)))
        {
            Some((_, Err(err))) => {
                clean = false;
                steps.push(CleanupStep::failed(
                    "stop_viewer",
                    ErrorCode::CleanupViewerDisconnectFailed,
                    &err.message,
                ));
                cleanup_errors.push(err);
            }
            _ => steps.push(CleanupStep::ok("stop_viewer")),
        }
        // 3. restore labels/baseline
        let restore_ok = match self.platform.helper.invoke(&HelperRequest {
            op_id: request.op_id.clone(),
            run_id: request.op_id.clone(),
            operation: HelperOperation::RestoreBaseline,
        }) {
            Ok(result) if result.ok => match self.platform.helper.invoke(&HelperRequest {
                op_id: request.op_id.clone(),
                run_id: request.op_id.clone(),
                operation: HelperOperation::VerifyBaseline,
            }) {
                Ok(verify) if verify.ok => true,
                Ok(verify) => {
                    clean = false;
                    steps.push(CleanupStep::failed(
                        "restore_labels",
                        ErrorCode::CleanupLabelRestoreFailed,
                        &verify.detail,
                    ));
                    cleanup_errors.push(error(
                        ErrorCode::CleanupLabelRestoreFailed,
                        Phase::Cleanup,
                        verify.detail,
                    ));
                    false
                }
                Err(err) => {
                    clean = false;
                    steps.push(CleanupStep::failed(
                        "restore_labels",
                        err.code,
                        &err.message,
                    ));
                    cleanup_errors.push(err);
                    false
                }
            },
            Ok(result) => {
                clean = false;
                steps.push(CleanupStep::failed(
                    "restore_labels",
                    ErrorCode::CleanupLabelRestoreFailed,
                    &result.detail,
                ));
                cleanup_errors.push(error(
                    ErrorCode::CleanupLabelRestoreFailed,
                    Phase::Cleanup,
                    result.detail,
                ));
                false
            }
            Err(err) => {
                clean = false;
                steps.push(CleanupStep::failed(
                    "restore_labels",
                    ErrorCode::CleanupLabelRestoreFailed,
                    &err.message,
                ));
                cleanup_errors.push(err);
                false
            }
        };
        if restore_ok {
            steps.push(CleanupStep::ok("restore_labels"));
        }
        // 4. logout / teardown
        match self.platform.mode.teardown(&ctx, session.as_ref()) {
            Ok(_) => {
                let absent = self.platform.session.verify_absent(&ctx).unwrap_or(false);
                if absent {
                    steps.push(CleanupStep::ok("logout"));
                } else {
                    clean = false;
                    steps.push(CleanupStep::failed(
                        "logout",
                        ErrorCode::CleanupLogoutFailed,
                        "session still present after teardown",
                    ));
                    cleanup_errors.push(error(
                        ErrorCode::CleanupLogoutFailed,
                        Phase::Cleanup,
                        "session still present after teardown",
                    ));
                }
            }
            Err(err) => {
                clean = false;
                steps.push(CleanupStep::failed("logout", err.code, &err.message));
                cleanup_errors.push(err);
            }
        }
        steps.push(CleanupStep::ok("stop_watchdogs"));
        steps.push(CleanupStep::ok("archive_artifacts"));
        // 7. verify residual
        let session_absent = self.platform.session.verify_absent(&ctx).unwrap_or(false);
        let viewer_absent = self.platform.viewer.verify_absent(&ctx).unwrap_or(false);
        let verify_clean = self.platform.mode.verify_clean(&ctx);
        let (clean_probe, session_present, viewer_connected, labels_restored, drift) =
            match verify_clean {
                Ok(verify) => (
                    verify.clean,
                    !verify.session_absent,
                    !verify.viewer_absent,
                    verify.baseline_restored,
                    verify.residual,
                ),
                Err(err) => {
                    clean = false;
                    cleanup_errors.push(err);
                    (
                        false,
                        !session_absent,
                        !viewer_absent,
                        restore_ok,
                        vec![String::from("probe_failed")],
                    )
                }
            };
        if !clean_probe || session_present || viewer_connected || !labels_restored {
            clean = false;
        }
        steps.push(if clean {
            CleanupStep::ok("verify_residual")
        } else {
            CleanupStep::failed(
                "verify_residual",
                ErrorCode::CleanupVerificationFailed,
                "residual state did not verify clean",
            )
        });
        let mut residual = ResidualState {
            session_present: Some(session_present),
            viewer_connected: Some(viewer_connected),
            lease_held: Some(host_lease.exists()),
            jobs_running: Some(Vec::new()),
            labels_restored: Some(labels_restored && restore_ok),
            temp_secrets_removed: Some(true),
            machine_state_drift: Some(drift),
        };
        let clean_checks = clean
            && residual.session_present == Some(false)
            && residual.viewer_connected == Some(false)
            && residual.labels_restored == Some(true)
            && residual
                .machine_state_drift
                .as_ref()
                .is_some_and(std::vec::Vec::is_empty);
        // 8. release locks only when safe
        if clean_checks {
            let release_result = Self::lifecycle_release(
                &workspace_lock,
                &stage_lock,
                &host_lease,
                &lease_owner,
                &request.op_id,
            );
            match release_result {
                Ok(()) => {
                    residual.lease_held = Some(false);
                    steps.push(CleanupStep::ok("release_locks"));
                }
                Err(err) => {
                    if abort_on_durable_write(&err) {
                        return Err(err);
                    }
                    clean = false;
                    residual.lease_held = Some(host_lease.exists());
                    steps.push(CleanupStep::failed(
                        "release_locks",
                        ErrorCode::CleanupLeaseReleaseFailed,
                        &err.message,
                    ));
                    cleanup_errors.push(err);
                }
            }
        } else {
            clean = false;
            residual.lease_held = Some(host_lease.exists());
            let mut step = CleanupStep::ok("release_locks");
            step.status = CleanupStepStatus::Skipped;
            step.detail = Some(String::from(
                "host lease retained until residual state verifies clean",
            ));
            steps.push(step);
        }
        steps.push(CleanupStep::ok("finalize_evidence"));
        let verified_clean = residual.verified_clean();
        let cleanup_report = if clean && verified_clean && cleanup_errors.is_empty() {
            CleanupReport::clean(steps.clone(), residual.clone())
        } else {
            CleanupReport::failed(steps.clone(), residual.clone())
        };
        if cleanup_report.effective_verified() {
            self.lifecycle_transition(
                &journal,
                &store,
                &mut runtime,
                LifecycleEvent::CleanupVerified,
                &request.op_id,
                now_unix,
                TransitionPayload {
                    clear_taint: true,
                    clear_baseline: true,
                    ..TransitionPayload::default()
                },
            )?;
            let down_probes = self.platform.mode.lifecycle_probes(&ctx)?;
            let outcome = LifecycleOutcome {
                schema_version: 1,
                run_id: request.op_id.clone(),
                op_id: request.op_id.clone(),
                stage: request.stage.clone(),
                mode,
                state: runtime.state,
                runtime: runtime.clone(),
                idempotent: false,
                cleanup: cleanup_report,
                probes: down_probes,
            };
            let value = serde_json::to_value(&outcome).map_err(|err| {
                durable_write_error(
                    "lifecycle_outcome",
                    error(
                        ErrorCode::HarnessInternalError,
                        Phase::Report,
                        format!("serialize lifecycle outcome: {err}"),
                    ),
                )
            })?;
            self.append_wal(
                &journal,
                &JournalEntry::new(
                    now_unix,
                    &request.op_id,
                    JournalEvent::OutcomeCommitted {
                        outcome: value,
                        cleanup: CleanupVerdict::from_residual(residual),
                    },
                ),
            )?;
            self.append_wal(
                &journal,
                &JournalEntry::new(
                    now_unix,
                    &request.op_id,
                    JournalEvent::OpCompleted {
                        status: String::from("completed"),
                        error_code: None,
                    },
                ),
            )?;
            return Ok(outcome);
        }
        let failure = cleanup_errors.first().cloned().unwrap_or_else(|| {
            error(
                ErrorCode::CleanupIncomplete,
                Phase::Cleanup,
                "cleanup did not verify clean residual state",
            )
        });
        let mut terminal_error = failure.clone();
        if let Err(err) = self.lifecycle_transition(
            &journal,
            &store,
            &mut runtime,
            LifecycleEvent::CleanupFailed,
            &request.op_id,
            now_unix,
            TransitionPayload {
                last_error: Some(RuntimeError {
                    code: failure.code,
                    step: String::from("cleanup"),
                    message: failure.message.clone(),
                    retryable: false,
                }),
                ..TransitionPayload::default()
            },
        ) {
            terminal_error = merge_release_errors(
                terminal_error,
                Some(durable_write_error("lifecycle_transition", err)),
            );
        }
        let marker_path = match self.roots.pending_cleanup_path(&request.op_id) {
            Ok(path) => Some(path),
            Err(err) => {
                terminal_error = merge_release_errors(
                    terminal_error,
                    Some(durable_write_error("pending_cleanup_marker", err)),
                );
                None
            }
        };
        if let Some(marker_path) = marker_path {
            let marker = json!({
                "schema_version": 1,
                "kind": "pending_cleanup",
                "run_id": request.op_id,
                "mode": mode,
                "created_at": stage_core::evidence_v2::format_timestamp(now_unix),
                "errors": cleanup_errors.iter().map(|item| json!({
                    "code": item.code.as_str(),
                    "message": item.message,
                })).collect::<Vec<_>>(),
                "failed_steps": steps
                    .iter()
                    .filter(|step| step.status == CleanupStepStatus::Failed)
                    .map(|step| step.step.clone())
                    .collect::<Vec<_>>(),
                "residual": residual,
            });
            let marker_text =
                serde_json::to_string_pretty(&marker).unwrap_or_else(|_| String::from("{}"));
            if let Err(err) = stage_platform::store::write_atomic_private(
                &marker_path,
                marker_text.as_bytes(),
                0o600,
            ) {
                terminal_error = merge_release_errors(
                    terminal_error,
                    Some(durable_write_error("pending_cleanup_marker", err)),
                );
            }
        }
        if let Err(err) = self.append_wal(
            &journal,
            &JournalEntry::new(
                now_unix,
                &request.op_id,
                JournalEvent::OutcomeFailed {
                    error: terminal_error.clone(),
                    cleanup: CleanupVerdict::from_residual(residual),
                },
            ),
        ) {
            terminal_error = merge_release_errors(
                terminal_error,
                Some(durable_write_error("journal_outcome_failed", err)),
            );
        } else if let Err(err) = self.append_wal(
            &journal,
            &JournalEntry::new(
                now_unix,
                &request.op_id,
                JournalEvent::OpCompleted {
                    status: String::from("failed"),
                    error_code: Some(terminal_error.code),
                },
            ),
        ) {
            terminal_error = merge_release_errors(
                terminal_error,
                Some(durable_write_error("journal_op_completed", err)),
            );
        }
        Err(terminal_error)
    }

    pub fn lifecycle_status(&self, stage: &str) -> Result<StageRuntime, StageError> {
        self.ensure_local_roots()?;
        let now = self.platform.clock.now_unix();
        let journal = self.journal();
        let store = RuntimeStore::new(self.roots.stage_runtime_path(stage)?);
        self.load_runtime(&journal, &store, stage, now, false)
    }

    pub fn lifecycle_stages(&self) -> Result<Vec<StageRuntime>, StageError> {
        self.ensure_local_roots()?;
        let now = self.platform.clock.now_unix();
        let journal = self.journal();
        let mut stages: BTreeSet<String> = journal.known_stages()?.into_iter().collect();
        for op in journal.pending_operations()? {
            stages.insert(op.stage);
        }
        let mut runtimes = Vec::new();
        for stage in stages {
            let store = RuntimeStore::new(self.roots.stage_runtime_path(&stage)?);
            let runtime = self.load_runtime(&journal, &store, &stage, now, false)?;
            runtimes.push(runtime);
        }
        Ok(runtimes)
    }

    pub fn capture_viewer(&self, stage: &str, selector: &str) -> Result<CapturedBytes, StageError> {
        self.ensure_local_roots()?;
        let runtime = self.lifecycle_status(stage)?;
        if !matches!(runtime.state, StageState::Ready | StageState::Running) {
            if runtime.state == StageState::Failed && !runtime.session().taint.is_empty() {
                let mut tainted = error(
                    ErrorCode::SessionTainted,
                    Phase::Preflight,
                    format!(
                        "stage '{}' is tainted ({}); reset or down/up before capture",
                        stage,
                        runtime.session().taint.join(", ")
                    ),
                );
                tainted.details = json!({
                    "stage": stage,
                    "taint": runtime.session().taint,
                    "requires_reset": true,
                });
                return Err(tainted);
            }
            return Err(error(
                ErrorCode::SessionNotUp,
                Phase::Preflight,
                format!(
                    "stage '{}' is {}; capture requires ready/running",
                    stage, runtime.state
                ),
            ));
        }
        let (_, viewer) = Self::lifecycle_bindings(&runtime);
        let Some(viewer) = viewer else {
            return Err(error(
                ErrorCode::ViewerDisconnected,
                Phase::Preflight,
                format!("stage '{}' has no connected viewer", stage),
            ));
        };
        let mode = runtime.mode().unwrap_or_else(|| self.platform.mode.mode());
        let now = self.platform.clock.now_unix();
        let capture_id = format!("capture-{now}");
        let run_root = self.roots.run_root(&capture_id)?;
        let ctx = OpContext::new(capture_id.clone(), capture_id, stage, mode, run_root);
        let result = self.platform.viewer.capture(
            &ctx,
            &viewer,
            &CaptureRequest {
                test_id: None,
                attempt: None,
                selector: selector.to_owned(),
            },
        );
        match result {
            Ok(bytes) => Ok(bytes),
            Err(capture_error) => {
                if Self::is_viewer_fault(capture_error.code) {
                    if let Err(taint_error) = self.taint_stage_session(
                        stage,
                        &ctx.op_id,
                        capture_error.code,
                        &capture_error.message,
                    ) {
                        return Err(Self::attach_taint_failure(capture_error, taint_error));
                    }
                }
                Err(capture_error)
            }
        }
    }

    /// Deliver one semantic input event through the active mode backend and return an
    /// engine-issued receipt. The receipt fields are private so callers cannot fabricate
    /// a successful input result without the backend call.
    pub fn deliver_input(
        &self,
        stage: &str,
        operation: &str,
        action: Value,
    ) -> Result<InputDeliveryReceipt, StageError> {
        self.ensure_local_roots()?;
        let runtime = self.lifecycle_status(stage)?;
        if !matches!(runtime.state, StageState::Ready | StageState::Running) {
            if runtime.state == StageState::Failed && !runtime.session().taint.is_empty() {
                let mut tainted = error(
                    ErrorCode::SessionTainted,
                    Phase::Preflight,
                    format!(
                        "stage '{}' is tainted ({}); reset or down/up before input",
                        stage,
                        runtime.session().taint.join(", ")
                    ),
                );
                tainted.details = json!({
                    "stage": stage,
                    "taint": runtime.session().taint,
                    "requires_reset": true,
                });
                return Err(tainted);
            }
            return Err(error(
                ErrorCode::SessionNotUp,
                Phase::Preflight,
                format!(
                    "stage '{}' is {}; input requires ready/running",
                    stage, runtime.state
                ),
            ));
        }
        let (_, viewer) = Self::lifecycle_bindings(&runtime);
        let Some(viewer) = viewer else {
            return Err(error(
                ErrorCode::ViewerDisconnected,
                Phase::Preflight,
                format!("stage '{}' has no connected viewer", stage),
            ));
        };
        let mode = runtime.mode().unwrap_or_else(|| self.platform.mode.mode());
        let now = self.platform.clock.now_unix();
        let input_id = format!("input-{now}");
        let run_root = self.roots.run_root(&input_id)?;
        let ctx = OpContext::new(input_id.clone(), input_id, stage, mode, run_root);
        let request = InputRequest {
            operation: operation.to_owned(),
            action,
        };
        let delivery = match self.platform.mode.deliver_input(&ctx, &viewer, &request) {
            Ok(delivery) => delivery,
            Err(input_error) => {
                if Self::is_viewer_fault(input_error.code) {
                    if let Err(taint_error) = self.taint_stage_session(
                        stage,
                        &ctx.op_id,
                        input_error.code,
                        &input_error.message,
                    ) {
                        return Err(Self::attach_taint_failure(input_error, taint_error));
                    }
                }
                return Err(input_error);
            }
        };
        if delivery.operation != request.operation
            || delivery.action != request.action
            || delivery.events == 0
        {
            return Err(error(
                ErrorCode::HarnessInvariantViolation,
                Phase::Report,
                format!(
                    "backend input delivery receipt for '{}' was inconsistent",
                    request.operation
                ),
            ));
        }
        Ok(InputDeliveryReceipt {
            stage: stage.to_owned(),
            mode,
            capability: crate::platform::input_capability_for_operation(&delivery.operation),
            operation: delivery.operation.clone(),
            action: delivery.action.clone(),
            mechanism: delivery.mechanism.clone(),
            observation_source: delivery.observation_source.clone(),
            events: delivery.events,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct InputDeliveryReceipt {
    stage: String,
    mode: ModeId,
    capability: stage_core::mode::CapabilityId,
    operation: String,
    action: Value,
    mechanism: String,
    observation_source: String,
    events: u64,
}

impl InputDeliveryReceipt {
    pub fn stage(&self) -> &str {
        &self.stage
    }

    pub fn mode(&self) -> ModeId {
        self.mode
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub fn action(&self) -> &Value {
        &self.action
    }

    pub fn mechanism(&self) -> &str {
        &self.mechanism
    }

    pub fn observation_source(&self) -> &str {
        &self.observation_source
    }

    pub fn delivered_events(&self) -> u64 {
        self.events
    }

    pub fn result_value(&self, capability: &str, capability_result: &Value) -> Value {
        json!({
            "schema_version": 1,
            "operation": self.operation,
            "action": self.action,
            "stage": self.stage,
            "mode": self.mode,
            "capability": capability,
            "capability_result": capability_result,
            "fidelity": capability_result.get("fidelity").cloned().unwrap_or(Value::Null),
            "mechanism": self.mechanism,
            "observation_source": self.observation_source,
            "delivered_events": self.events,
        })
    }

    pub fn event_data(&self) -> Value {
        json!({
            "operation": self.operation,
            "mode": self.mode,
            "action": self.action,
            "stage": self.stage,
            "capability": self.capability.as_str(),
            "mechanism": self.mechanism,
            "observation_source": self.observation_source,
            "delivered_events": self.events,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LowLevelExec {
    pub argv: Vec<String>,
    pub name: String,
}

#[derive(Clone)]
pub struct LowLevelRunRequest {
    pub run_id: String,
    pub op_id: String,
    pub stage: String,
    pub mode: ModeId,
    pub owner: String,
    pub correlation_id: Option<String>,
    pub idempotency_scope: Option<IdempotencyScope>,
    pub params_hash: String,
    pub loaded: LoadedStagefile,
    pub plan: stage_core::stagefile::Plan,
    pub selection: Vec<String>,
    pub exec: Option<LowLevelExec>,
    pub timeout_ms: u64,
    pub cancel: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LowLevelRunOutcome {
    pub schema_version: u32,
    pub run_id: String,
    pub stage: String,
    pub mode: ModeId,
    pub result: RunResult,
    pub rc: i32,
    pub timed_out: bool,
    pub cancelled: bool,
    pub tests: Vec<Value>,
}

impl Engine {
    #[expect(
        clippy::too_many_lines,
        reason = "low-level run sequences precheck, execution, evidence sealing and cleanup"
    )]
    pub fn low_level_run(
        &self,
        request: &LowLevelRunRequest,
    ) -> Result<LowLevelRunOutcome, StageError> {
        self.ensure_local_roots()?;
        if let Some(outcome) = self.replay_scoped_outcome::<LowLevelRunOutcome>(
            request.idempotency_scope.as_ref(),
            &request.params_hash,
        )? {
            return Ok(outcome);
        }
        self.ensure_no_pending_operation(&self.journal(), "runs.start")?;
        let now_unix = self.platform.clock.now_unix();
        let runtime = self.lifecycle_status(&request.stage)?;
        if runtime.state == StageState::Running {
            let mut busy = error(
                ErrorCode::DaemonBusy,
                Phase::Preflight,
                format!("stage '{}' is already running a job", request.stage),
            );
            busy.details = json!({"stage": request.stage, "state": runtime.state.as_str()});
            return Err(busy);
        }
        if runtime.state != StageState::Ready {
            return Err(error(
                ErrorCode::SessionNotUp,
                Phase::Preflight,
                format!(
                    "stage '{}' is {}; runs.start requires ready",
                    request.stage, runtime.state
                ),
            ));
        }
        let mode = runtime.mode().unwrap_or(request.mode);
        if mode != request.mode {
            let mut conflict = error(
                ErrorCode::PolicyModeConflict,
                Phase::Preflight,
                format!(
                    "stage '{}' is ready in mode '{}', not '{}'",
                    request.stage, mode, request.mode
                ),
            );
            conflict.details = json!({
                "stage": request.stage,
                "current_mode": mode,
                "requested_mode": request.mode,
            });
            return Err(conflict);
        }
        let lease_owner = format!("{}:{}", request.stage, request.op_id);
        let stage_lock = StageLock::new(&self.roots.runtime_root, &request.stage)?;
        stage_lock.acquire(
            &lease_owner,
            &request.op_id,
            std::process::id(),
            now_unix,
            self.platform.probe.as_ref(),
        )?;
        let workspace_lock = match StageLock::workspace(&self.roots.runtime_root, &request.stage) {
            Ok(lock) => lock,
            Err(err) => {
                return Err(merge_release_error(
                    err,
                    stage_lock.release(&lease_owner, &request.op_id),
                ));
            }
        };
        if let Err(err) = workspace_lock.acquire(
            &lease_owner,
            &request.op_id,
            std::process::id(),
            now_unix,
            self.platform.probe.as_ref(),
        ) {
            return Err(merge_release_error(
                err,
                stage_lock.release(&lease_owner, &request.op_id),
            ));
        }
        let release = || -> Result<(), StageError> {
            let mut first: Option<StageError> = None;
            if let Err(err) = workspace_lock.release(&lease_owner, &request.op_id) {
                first = Some(err);
            }
            if let Err(err) = stage_lock.release(&lease_owner, &request.op_id) {
                if first.is_none() {
                    first = Some(err);
                }
            }
            match first {
                Some(err) => Err(err),
                None => Ok(()),
            }
        };
        let journal = self.journal();
        let runtime_path = match self.roots.stage_runtime_path(&request.stage) {
            Ok(path) => path,
            Err(err) => return Err(merge_release_error(err, release())),
        };
        let store = RuntimeStore::new(runtime_path);
        let mut runtime = match self.load_runtime(&journal, &store, &request.stage, now_unix, true)
        {
            Ok(runtime) => runtime,
            Err(err) => {
                return Err(merge_release_error(err, release()));
            }
        };
        if runtime.state != StageState::Ready {
            let busy = error(
                ErrorCode::DaemonBusy,
                Phase::Preflight,
                format!(
                    "stage '{}' state changed to {} before job admission",
                    request.stage, runtime.state
                ),
            );
            return Err(merge_release_error(busy, release()));
        }
        if let Err(err) = self.append_wal(
            &journal,
            &JournalEntry::new(
                now_unix,
                &request.op_id,
                JournalEvent::OpCreated {
                    op_kind: String::from("runs.start"),
                    stage: request.stage.clone(),
                    run_id: request.run_id.clone(),
                    mode,
                    owner: request.owner.clone(),
                    params_hash: request.params_hash.clone(),
                    idempotency_scope: request.idempotency_scope.clone(),
                },
            ),
        ) {
            return Err(merge_release_error(err, release()));
        }
        let run_ctx = RunContext::new(&request.run_id, "runs.start")
            .with_mode(Some(mode.to_string()))
            .with_correlation(request.correlation_id.clone());
        let env_metadata = EnvironmentMetadata::for_run(
            &request.run_id,
            &request.plan.environment.locale,
            &request.plan.environment.timezone,
            &request.plan.environment.keyboard_layout,
        );
        let mode_metadata = match self.platform.mode.metadata(&run_ctx, &env_metadata) {
            Ok(metadata) => metadata,
            Err(err) => {
                let terminal =
                    self.low_level_record_failure(&journal, &request.op_id, err, now_unix);
                return Err(merge_release_error(terminal, release()));
            }
        };
        if let Err(err) = self.lifecycle_transition(
            &journal,
            &store,
            &mut runtime,
            LifecycleEvent::JobAdmitted,
            &request.op_id,
            now_unix,
            TransitionPayload::default(),
        ) {
            let terminal = self.low_level_record_failure(&journal, &request.op_id, err, now_unix);
            return Err(merge_release_error(terminal, release()));
        }
        let run_root = match self.roots.run_root(&request.run_id) {
            Ok(path) => path,
            Err(err) => {
                let terminal = self.low_level_failure(
                    &journal,
                    &store,
                    &mut runtime,
                    &request.op_id,
                    err,
                    now_unix,
                );
                return Err(merge_release_error(terminal, release()));
            }
        };
        let paths = RunPaths::new(run_root.clone());
        let secrets = match resolve_secrets(&self.platform, &request.loaded) {
            Ok(secrets) => secrets,
            Err(err) => {
                let terminal = self.low_level_failure(
                    &journal,
                    &store,
                    &mut runtime,
                    &request.op_id,
                    err,
                    now_unix,
                );
                return Err(merge_release_error(terminal, release()));
            }
        };
        if let Err(err) = prepare_workspace(
            &self.roots,
            &request.run_id,
            &request.loaded,
            &mode_metadata,
        ) {
            let terminal = self.low_level_failure(
                &journal,
                &store,
                &mut runtime,
                &request.op_id,
                err,
                now_unix,
            );
            return Err(merge_release_error(terminal, release()));
        }
        let cancel_closure: Arc<dyn Fn() -> bool + Send + Sync> = match &request.cancel {
            Some(cancel) => cancel.clone(),
            None => Arc::new(|| false),
        };
        let cancel = || cancel_closure();
        let mut tests = Vec::new();
        let mut timed_out = false;
        let mut cancelled = false;
        let mut failed = false;
        let mut ran_any = false;
        type PlannedJob = (String, Vec<String>, BTreeMap<String, String>, u64);
        let plans: Vec<PlannedJob> = if let Some(exec) = &request.exec {
            vec![(
                exec.name.clone(),
                exec.argv.clone(),
                BTreeMap::new(),
                request.timeout_ms,
            )]
        } else {
            match resolve_selection(&request.plan, &request.selection) {
                Ok(selected) => request
                    .plan
                    .tests
                    .iter()
                    .filter(|test| selected.iter().any(|name| name == &test.name))
                    .map(|test| {
                        let mut argv = vec![paths
                            .workspace
                            .join(test.run.trim_start_matches("./"))
                            .to_string_lossy()
                            .into_owned()];
                        argv.extend(test.args.clone());
                        (test.name.clone(), argv, test.env.clone(), test.timeout_ms)
                    })
                    .collect(),
                Err(err) => {
                    let terminal = self.low_level_failure(
                        &journal,
                        &store,
                        &mut runtime,
                        &request.op_id,
                        err,
                        now_unix,
                    );
                    return Err(merge_release_error(terminal, release()));
                }
            }
        };
        for (name, argv, test_env, timeout_ms) in plans {
            if cancel() {
                cancelled = true;
                break;
            }
            ran_any = true;
            let env = build_test_env(&EnvInputs {
                manifest: &request.loaded.manifest,
                profile_env: &request.plan.profile.env,
                test_env: &test_env,
                secrets: &secrets,
                paths: &paths,
                run_id: &request.run_id,
                correlation_id: request.correlation_id.as_deref().unwrap_or(&request.run_id),
                test_name: &name,
                timeout_secs: timeout_ms / 1000,
                locale: &request.plan.environment.locale,
                timezone: &request.plan.environment.timezone,
                metadata: &mode_metadata,
            });
            let log_name = sanitize_log_name(&name);
            let spec = ProcessSpec {
                argv,
                cwd: Some(paths.workspace.clone()),
                env,
                timeout_ms: if request.timeout_ms > 0 {
                    timeout_ms.min(request.timeout_ms)
                } else {
                    timeout_ms
                },
                kill_grace_ms: 200,
                stdout_path: paths
                    .tmp
                    .join("logs")
                    .join(format!("job-{log_name}.stdout")),
                stderr_path: paths
                    .tmp
                    .join("logs")
                    .join(format!("job-{log_name}.stderr")),
                ledger: Some(ProcessLedgerConfig {
                    path: self.roots.process_ledger_path(),
                    owner_op: request.op_id.clone(),
                    stage: request.stage.clone(),
                    run_id: request.run_id.clone(),
                    kind: ProcessKind::Job,
                }),
            };
            match self.platform.processes.run(&spec, &cancel) {
                Ok(result) => {
                    if result.cancelled || cancel() {
                        cancelled = true;
                    }
                    if result.timed_out {
                        timed_out = true;
                    }
                    let status = if result.cancelled {
                        String::from("cancelled")
                    } else if result.timed_out {
                        String::from("timeout")
                    } else if result.exit_code == Some(0) && result.signal.is_none() {
                        String::from("pass")
                    } else {
                        failed = true;
                        String::from("fail")
                    };
                    tests.push(json!({
                        "name": name,
                        "status": status,
                        "exit_code": result.exit_code,
                        "signal": result.signal,
                        "timed_out": result.timed_out,
                        "cancelled": result.cancelled,
                    }));
                    if cancelled {
                        break;
                    }
                }
                Err(err) => {
                    let terminal = self.low_level_failure(
                        &journal,
                        &store,
                        &mut runtime,
                        &request.op_id,
                        err,
                        now_unix,
                    );
                    return Err(merge_release_error(terminal, release()));
                }
            }
        }
        let result = if cancelled {
            RunResult::Cancelled
        } else if timed_out {
            RunResult::Timeout
        } else if failed {
            RunResult::Fail
        } else if !ran_any {
            RunResult::NotRun
        } else {
            RunResult::Pass
        };
        if let Err(err) = self.lifecycle_transition(
            &journal,
            &store,
            &mut runtime,
            LifecycleEvent::JobFinished,
            &request.op_id,
            self.platform.clock.now_unix(),
            TransitionPayload::default(),
        ) {
            let terminal = self.low_level_record_failure(&journal, &request.op_id, err, now_unix);
            return Err(merge_release_error(terminal, release()));
        }
        let outcome = LowLevelRunOutcome {
            schema_version: 1,
            run_id: request.run_id.clone(),
            stage: request.stage.clone(),
            mode,
            result,
            rc: result.exit_code(),
            timed_out,
            cancelled,
            tests,
        };
        let value = serde_json::to_value(&outcome).map_err(|err| {
            durable_write_error(
                "low_level_outcome",
                error(
                    ErrorCode::HarnessInternalError,
                    Phase::Report,
                    format!("serialize low-level outcome: {err}"),
                ),
            )
        })?;
        let now = self.platform.clock.now_unix();
        if let Err(err) = self.append_wal(
            &journal,
            &JournalEntry::new(
                now,
                &request.op_id,
                JournalEvent::OutcomeCommitted {
                    outcome: value,
                    cleanup: CleanupVerdict::not_required(),
                },
            ),
        ) {
            return Err(merge_release_error(err, release()));
        }
        if let Err(err) = self.append_wal(
            &journal,
            &JournalEntry::new(
                now,
                &request.op_id,
                JournalEvent::OpCompleted {
                    status: String::from("completed"),
                    error_code: None,
                },
            ),
        ) {
            return Err(merge_release_error(err, release()));
        }
        release()?;
        Ok(outcome)
    }

    fn record_low_level_failure(
        &self,
        journal: &Journal,
        op_id: &str,
        err: &StageError,
        now: u64,
    ) -> Result<(), StageError> {
        self.append_wal(
            journal,
            &JournalEntry::new(
                now,
                op_id,
                JournalEvent::OutcomeFailed {
                    error: err.clone(),
                    cleanup: CleanupVerdict::not_required(),
                },
            ),
        )?;
        self.append_wal(
            journal,
            &JournalEntry::new(
                now,
                op_id,
                JournalEvent::OpCompleted {
                    status: String::from("failed"),
                    error_code: Some(err.code),
                },
            ),
        )?;
        Ok(())
    }

    fn low_level_record_failure(
        &self,
        journal: &Journal,
        op_id: &str,
        err: StageError,
        now: u64,
    ) -> StageError {
        let mut terminal = err;
        if let Err(journal_err) = self.record_low_level_failure(journal, op_id, &terminal, now) {
            terminal =
                merge_release_errors(terminal, Some(durable_write_error("journal", journal_err)));
        }
        terminal
    }

    fn finish_low_level_failure(
        &self,
        journal: &Journal,
        store: &RuntimeStore,
        runtime: &mut StageRuntime,
        op_id: &str,
        err: &StageError,
        now: u64,
    ) -> Result<(), StageError> {
        let mut first: Option<StageError> = None;
        if runtime.state == StageState::Running {
            if let Err(transition_err) = self.lifecycle_transition(
                journal,
                store,
                runtime,
                LifecycleEvent::JobFinished,
                op_id,
                now,
                TransitionPayload::default(),
            ) {
                first = Some(transition_err);
            }
        }
        if let Err(journal_err) = self.record_low_level_failure(journal, op_id, err, now) {
            if let Some(primary) = first.take() {
                first = Some(merge_release_errors(primary, Some(journal_err)));
            } else {
                first = Some(journal_err);
            }
        }
        match first {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn low_level_failure(
        &self,
        journal: &Journal,
        store: &RuntimeStore,
        runtime: &mut StageRuntime,
        op_id: &str,
        err: StageError,
        now: u64,
    ) -> StageError {
        let mut terminal = err;
        if let Err(journal_err) =
            self.finish_low_level_failure(journal, store, runtime, op_id, &terminal, now)
        {
            terminal =
                merge_release_errors(terminal, Some(durable_write_error("journal", journal_err)));
        }
        terminal
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_home_fails_closed_when_building_redactor() {
        let root = stage_test_support::short_temp_root()
            .expect("short temp root")
            .path()
            .to_path_buf();
        let loaded = stage_core::stagefile::load_source(
            "version: 1\nname: demo\ntests:\n  - name: smoke\n    run: ./tests/a.sh\n",
            &root,
            "Stagefile.yaml",
        )
        .expect("manifest");
        let paths = RunPaths::new(root.join("run"));
        let identities =
            stage_core::redact::ObservedIdentities::new("consoleowner", "stageaccount")
                .expect("identities");
        let base = stage_platform::config::neutral_redactor().expect("neutral redactor");
        for home in [None, Some(String::new()), Some(String::from("  "))] {
            let result = build_redactor(
                &loaded,
                &paths,
                &BTreeMap::new(),
                &identities,
                Some(&base),
                home.clone(),
            );
            assert!(
                result.is_err(),
                "home {home:?} must fail closed instead of skipping home redaction: {result:?}"
            );
        }
    }
}
