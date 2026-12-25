#![expect(
    clippy::too_many_lines,
    reason = "daemon operation handlers keep each protocol flow contiguous for auditability"
)]

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use stage_core::api::{self, OperationDescriptor, RpcRequest, PROTOCOL_VERSION};
use stage_core::doctor::{DoctorCheck, DoctorReport};
use stage_core::error::{
    CleanupReport, ErrorCode, ErrorEnvelope, PartialState, Phase, Remediation, ResidualState,
    RetryRequirement, RunContext, StageError,
};
use stage_core::evidence_v2::{EventCategoryV2, RunResult};
use stage_core::mode::ModeId;
use stage_core::stagefile::{
    LoadedStagefile, OverrideSource, PlanOptions, PlanOverride, StagefileError,
};
use stage_engine::engine::{
    LifecycleRequest, LowLevelExec, LowLevelRunOutcome, LowLevelRunRequest, RecoveryReport,
    TestRunRequest,
};
use stage_engine::journal::{
    IdempotencyScope, Journal, JournalIdempotencyRecord, MutationBegin, PendingOperation,
};
use stage_engine::locks::{inspect_runtime_locks, HostLease, RuntimeLockInspection, StageLock};
use stage_engine::platform::{OpContext, ViewerBinding};
use stage_platform::events_v2::{EventFilter, EventV2, SubscriptionNext};
use stage_platform::store;

use crate::daemon::{
    run_meta_for, stamp_envelope_backend, ApprovalRecord, DaemonInner, DaemonResponse,
    PendingRecovery, RunMetaInput,
};
use crate::runs::{finished_from_error, finished_from_outcome, FinishedRun, RunHandle};

fn request_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Parse, message)
}

fn parse_mode(text: &str) -> Result<ModeId, StageError> {
    text.trim().parse::<ModeId>().map_err(|_| {
        let mut error = request_error(
            ErrorCode::ConfigModeUnknown,
            format!("unknown mode '{text}' (expected shadow, twin or bare)"),
        );
        error.details = json!({"mode": text, "allowed": ["shadow", "twin", "bare"]});
        error
    })
}

fn stage_error_from_stagefile(error: StagefileError) -> StageError {
    error.errors.into_iter().next().unwrap_or_else(|| {
        StageError::new(
            ErrorCode::ConfigStagefileInvalid,
            Phase::Parse,
            "Stagefile validation failed",
        )
    })
}

fn manifest_location(params: &Value) -> Result<(Option<PathBuf>, PathBuf), StageError> {
    let cwd_param = match params.get("cwd") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if !text.trim().is_empty() => {
            let path = PathBuf::from(text);
            if !path.is_absolute() {
                return Err(request_error(
                    ErrorCode::RequestInvalid,
                    "cwd must be an absolute path supplied by the client",
                ));
            }
            if !path.is_dir() {
                return Err(request_error(
                    ErrorCode::ConfigUsageInvalid,
                    format!(
                        "client cwd '{}' is not an existing directory",
                        path.display()
                    ),
                ));
            }
            Some(path)
        }
        Some(_) => {
            return Err(request_error(
                ErrorCode::RequestInvalid,
                "cwd must be a non-empty absolute path string",
            ))
        }
    };
    let file_param = match params.get("file") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if !text.trim().is_empty() => Some(PathBuf::from(text)),
        Some(_) => {
            return Err(request_error(
                ErrorCode::RequestInvalid,
                "file must be a non-empty path string",
            ))
        }
    };
    let (cwd, explicit) = match (cwd_param, file_param) {
        (Some(cwd), Some(file)) => {
            let resolved = if file.is_absolute() {
                file
            } else {
                cwd.join(file)
            };
            (cwd, Some(resolved))
        }
        (Some(cwd), None) => (cwd, None),
        (None, Some(file)) if file.is_absolute() => {
            let parent = file
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .ok_or_else(|| {
                    request_error(
                        ErrorCode::RequestInvalid,
                        "resolved manifest path has no parent directory",
                    )
                })?;
            (parent, Some(file))
        }
        (None, Some(_)) => {
            return Err(request_error(
                ErrorCode::RequestInvalid,
                "relative manifest path requires client cwd",
            ))
        }
        (None, None) => {
            return Err(request_error(
                ErrorCode::RequestInvalid,
                "manifest request requires client cwd or resolved manifest path",
            ))
        }
    };
    if !cwd.is_dir() {
        return Err(request_error(
            ErrorCode::ConfigUsageInvalid,
            format!(
                "client cwd '{}' is not an existing directory",
                cwd.display()
            ),
        ));
    }
    Ok((explicit, cwd))
}

fn load_manifest(_inner: &DaemonInner, params: &Value) -> Result<LoadedStagefile, StageError> {
    let (explicit, cwd) = manifest_location(params)?;
    let discovered =
        stage_project::discover(explicit.as_deref(), &cwd).map_err(stage_error_from_stagefile)?;
    let loaded = stage_project::load_discovered(discovered).map_err(stage_error_from_stagefile)?;
    if let Some(stage) = params.get("stage").and_then(Value::as_str) {
        if stage != loaded.manifest.name {
            return Err(request_error(
                ErrorCode::ConfigStageNotFound,
                format!(
                    "Stagefile declares stage '{}', not '{stage}'",
                    loaded.manifest.name
                ),
            ));
        }
    }
    Ok(loaded)
}

fn requested_modes_from_params(params: &Value) -> Result<Option<Vec<ModeId>>, StageError> {
    let mode = params.get("mode").and_then(Value::as_str);
    let modes = params.get("modes").and_then(Value::as_array);
    if mode.is_some() && modes.is_some() {
        return Err(request_error(
            ErrorCode::ConfigOptionConflict,
            "mode and modes are mutually exclusive",
        ));
    }
    if let Some(modes) = modes {
        let mut parsed = Vec::new();
        for item in modes {
            let Some(text) = item.as_str() else {
                return Err(request_error(
                    ErrorCode::RequestInvalid,
                    "modes entries must be strings",
                ));
            };
            let mode = parse_mode(text)?;
            if !parsed.contains(&mode) {
                parsed.push(mode);
            }
        }
        if parsed.is_empty() {
            return Err(request_error(
                ErrorCode::ConfigOptionConflict,
                "modes must not be empty",
            ));
        }
        return Ok(Some(parsed));
    }
    match mode {
        Some(text) => Ok(Some(vec![parse_mode(text)?])),
        None => Ok(None),
    }
}

fn build_plan_for(
    loaded: &LoadedStagefile,
    params: &Value,
    modes_override: Option<Vec<ModeId>>,
) -> Result<stage_core::stagefile::PlanOutcome, StageError> {
    let mut overrides = Vec::new();
    if params.get("file").is_some() {
        overrides.push(PlanOverride {
            field: String::from("file"),
            source: OverrideSource::Cli,
            value: json!(loaded.display_path),
        });
    }
    let profile = params
        .get("profile")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let modes = modes_override.or(requested_modes_from_params(params)?);
    if let Some(modes) = &modes {
        overrides.push(PlanOverride {
            field: String::from("modes"),
            source: OverrideSource::Cli,
            value: json!(modes
                .iter()
                .map(|mode| mode.to_string())
                .collect::<Vec<_>>()),
        });
    }
    if let Some(profile) = &profile {
        overrides.push(PlanOverride {
            field: String::from("profile"),
            source: OverrideSource::Cli,
            value: json!(profile),
        });
    }
    let options = PlanOptions {
        modes,
        profile,
        overrides,
        probe: None,
        frozen: params
            .get("frozen")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };
    stage_project::build_plan(loaded, &options).map_err(stage_error_from_stagefile)
}

fn canonical_params_hash(params: &Value) -> String {
    api::idempotency_params_hash(params)
}

pub fn recover_on_startup(inner: &Arc<DaemonInner>) -> Result<RecoveryReport, StageError> {
    let journal = Journal::new(inner.roots.journal_path());
    let pending = journal.pending_operations()?;
    let mut modes = BTreeSet::new();
    for op in &pending {
        modes.insert(op.mode);
    }
    let mut engines = Vec::new();
    if modes.is_empty() {
        let mut first_error: Option<StageError> = None;
        for mode in [ModeId::Twin, ModeId::Shadow, ModeId::Bare] {
            match inner.engine_for(mode) {
                Ok(engine) => {
                    engines.push(engine);
                    break;
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if engines.is_empty() {
            return Err(first_error.unwrap_or_else(|| {
                StageError::new(
                    ErrorCode::CapabilityModeUnavailable,
                    Phase::Preflight,
                    "no platform backend is available for staged",
                )
            }));
        }
    } else {
        for mode in modes {
            engines.push(inner.engine_for(mode)?);
        }
    }
    let now = inner.now();
    let mut merged = RecoveryReport {
        recovered_staging: Vec::new(),
        recovered_operations: Vec::new(),
        viewer_recovery: Vec::new(),
        skipped: Vec::new(),
        errors: Vec::new(),
    };
    for engine in &engines {
        let report = engine.recover(now, inner.config.stale_staging_secs)?;
        merged.recovered_staging.extend(report.recovered_staging);
        merged
            .recovered_operations
            .extend(report.recovered_operations);
        merged.viewer_recovery.extend(report.viewer_recovery);
        merged.skipped.extend(report.skipped);
        merged.errors.extend(report.errors);
    }
    if let Some(error) = merged.errors.first() {
        return Err(error.clone());
    }
    Ok(merged)
}

fn recovery_inspection_error(operation: &str, cause: &StageError) -> StageError {
    let boundary = cause
        .durable_write
        .as_ref()
        .map(|write| write.boundary.clone())
        .unwrap_or_else(|| String::from("journal.pending_operations"));
    let mut error = StageError::new(
        ErrorCode::DaemonRecoveryRequired,
        Phase::Preflight,
        format!(
            "cannot inspect pending operations before '{operation}' (failing boundary '{boundary}'): {}",
            cause.message
        ),
    )
    .with_conditional_retry(
        1,
        vec![RetryRequirement::RemediationComplete],
        "repair the host journal read failure, then retry; recovery is attempted in-process before admission",
    );
    error.details = json!({
        "operation": operation,
        "boundary": boundary,
        "cause": cause.code.as_str(),
        "cause_message": cause.message,
        "status": "recovery_required",
        "recoverable": true,
    });
    error = error.with_remediation(Remediation::for_code(
        ErrorCode::DaemonRecoveryRequired,
        format!(
            "Repair the state directory read failure at '{boundary}', then retry '{operation}'."
        ),
    ));
    error
}

fn recovery_required_error(
    pending: &PendingRecovery,
    requested_operation: &str,
    cause: &StageError,
    boundary_override: Option<&str>,
) -> StageError {
    let boundary = boundary_override
        .map(str::to_owned)
        .or_else(|| {
            cause
                .durable_write
                .as_ref()
                .map(|write| write.boundary.clone())
        })
        .unwrap_or_else(|| String::from("recovery.pending"));
    let mut error = StageError::new(
        ErrorCode::DaemonRecoveryRequired,
        Phase::Preflight,
        format!(
            "operation '{}' on stage '{}' requires in-process recovery before '{requested_operation}' (failing boundary '{boundary}'): {}",
            pending.op_id, pending.stage, cause.message
        ),
    )
    .with_conditional_retry(
        1,
        vec![RetryRequirement::RemediationComplete],
        "restore write access for the failing boundary, then retry; the daemon reconciles the pending operation in-process",
    );
    error.details = json!({
        "op_id": pending.op_id,
        "pending_op_id": pending.op_id,
        "pending_operation": pending.op_kind,
        "stage": pending.stage,
        "run_id": pending.run_id,
        "mode": pending.mode,
        "phase": pending.last_phase,
        "boundary": boundary,
        "operation": requested_operation,
        "cause": cause.code.as_str(),
        "cause_message": cause.message,
        "status": "recovery_required",
        "recoverable": true,
    });
    error = error.with_remediation(Remediation::for_code(
        ErrorCode::DaemonRecoveryRequired,
        format!(
            "Fix the write failure at '{boundary}', then retry '{requested_operation}'; staged reconciles pending operation '{}' in-process before admitting new work.",
            pending.op_id
        ),
    ));
    error
}

fn pending_operation_active_in_daemon(inner: &DaemonInner, op: &PendingOperation) -> bool {
    if HostLease::new(inner.roots.host_lease_path())
        .status(0)
        .ok()
        .flatten()
        .is_some_and(|holder| holder.op_id == op.op_id)
    {
        return true;
    }
    if let Ok(lock) = StageLock::new(&inner.roots.runtime_root, &op.stage) {
        if lock
            .holder()
            .ok()
            .flatten()
            .is_some_and(|holder| holder.op_id == op.op_id)
        {
            return true;
        }
    }
    if let Ok(lock) = StageLock::workspace(&inner.roots.runtime_root, &op.stage) {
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

pub fn refresh_pending_recovery(
    inner: &Arc<DaemonInner>,
    boundary: Option<&str>,
) -> Result<Vec<PendingRecovery>, StageError> {
    let journal = Journal::new(inner.roots.journal_path());
    let pending: Vec<PendingOperation> = journal
        .pending_operations()?
        .into_iter()
        .filter(|op| !pending_operation_active_in_daemon(inner, op))
        .collect();
    let mut entries = inner
        .pending_recovery
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut next = BTreeMap::new();
    for op in pending {
        let inherited = entries
            .get(&op.op_id)
            .and_then(|entry| entry.boundary.clone());
        let entry = PendingRecovery {
            op_id: op.op_id.clone(),
            op_kind: op.op_kind,
            stage: op.stage,
            run_id: op.run_id,
            mode: op.mode.to_string(),
            last_phase: op.last_phase,
            boundary: inherited.or_else(|| boundary.map(str::to_owned)),
        };
        next.insert(op.op_id, entry);
    }
    *entries = next;
    Ok(entries.values().cloned().collect())
}

pub fn pending_recovery_snapshot(
    inner: &Arc<DaemonInner>,
) -> Result<Vec<PendingRecovery>, StageError> {
    refresh_pending_recovery(inner, None)
}

fn is_engine_admission_operation(operation: &str) -> bool {
    matches!(
        operation,
        "tests.run"
            | "runs.start"
            | "stages.up"
            | "stages.down"
            | "stages.reset"
            | "shots.capture"
            | "input.click"
            | "input.move"
            | "input.drag"
            | "input.type"
            | "input.key"
            | "input.combo"
    )
}

fn ensure_recovered_for_admission(
    inner: &Arc<DaemonInner>,
    operation: &str,
) -> Result<(), StageError> {
    let pending = match refresh_pending_recovery(inner, None) {
        Ok(pending) => pending,
        Err(cause) => return Err(recovery_inspection_error(operation, &cause)),
    };
    if pending.is_empty() {
        return Ok(());
    }
    let _gate = inner
        .recovery_gate
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let pending = match refresh_pending_recovery(inner, None) {
        Ok(pending) => pending,
        Err(cause) => return Err(recovery_inspection_error(operation, &cause)),
    };
    if pending.is_empty() {
        return Ok(());
    }
    let first = pending[0].clone();
    match recover_on_startup(inner) {
        Ok(report) => {
            if let Some(cause) = report.errors.first() {
                let boundary = cause
                    .durable_write
                    .as_ref()
                    .map(|write| write.boundary.clone());
                let remaining = refresh_pending_recovery(inner, boundary.as_deref())
                    .unwrap_or_else(|_| pending.clone());
                let target = remaining.first().cloned().unwrap_or(first);
                return Err(recovery_required_error(&target, operation, cause, None));
            }
            let remaining = refresh_pending_recovery(inner, None)?;
            if !remaining.is_empty() {
                let boundary = report
                    .skipped
                    .first()
                    .map(|skip| format!("recovery.skipped.{}", skip.reason))
                    .unwrap_or_else(|| String::from("recovery.pending"));
                let cause = StageError::new(
                    ErrorCode::DaemonRecoveryRequired,
                    Phase::Preflight,
                    format!(
                        "in-process recovery left {} pending operation(s)",
                        remaining.len()
                    ),
                );
                let remaining =
                    refresh_pending_recovery(inner, Some(&boundary)).unwrap_or(remaining);
                let target = remaining.first().cloned().unwrap_or(first);
                return Err(recovery_required_error(
                    &target,
                    operation,
                    &cause,
                    Some(&boundary),
                ));
            }
            Ok(())
        }
        Err(cause) => {
            let boundary = cause
                .durable_write
                .as_ref()
                .map(|write| write.boundary.clone())
                .unwrap_or_else(|| format!("recovery.{}", cause.code.as_str()));
            let remaining = refresh_pending_recovery(inner, Some(&boundary))
                .unwrap_or_else(|_| pending.clone());
            let target = remaining.first().cloned().unwrap_or(first);
            Err(recovery_required_error(
                &target,
                operation,
                &cause,
                Some(&boundary),
            ))
        }
    }
}

pub fn resolve_pending_mutations(inner: &Arc<DaemonInner>) -> Result<(), StageError> {
    let journal = Journal::new(inner.roots.journal_path());
    let pending = journal.pending_mutations()?;
    for item in pending {
        if let Some(record) = journal.idempotency_record(&item.scope)? {
            if record.committed.is_some() || record.failed.is_some() {
                continue;
            }
        }
        let outcome = resolve_interrupted_mutation_envelope(inner, &journal, &item)?;
        journal.mutation_complete(&item.scope, outcome, inner.now())?;
    }
    Ok(())
}

fn synthetic_request(op: &str) -> RpcRequest {
    RpcRequest {
        op: op.to_owned(),
        id: None,
        protocol_version: Some(PROTOCOL_VERSION),
        idempotency_key: None,
        owner: None,
        correlation_id: None,
        request_id: None,
        params: json!({}),
    }
}

fn recorded_failure_envelope(
    inner: &DaemonInner,
    operation: &str,
    request: &RpcRequest,
    run_id: Option<String>,
    record: Option<&JournalIdempotencyRecord>,
    key: &str,
) -> ErrorEnvelope {
    let run_id = run_id
        .or_else(|| record.map(|item| item.run_id.clone()))
        .filter(|value| !value.is_empty());
    if let Some(record) = record {
        if let Some(failed) = record.failed.clone() {
            if let Ok(mut failure) = serde_json::from_value::<StageError>(failed) {
                failure.details = json!({
                    "key": key,
                    "operation": operation,
                    "op_id": record.op_id,
                    "status": "failed",
                    "recoverable": false,
                });
                return inner.failure_envelope(
                    operation,
                    request,
                    run_id,
                    vec![failure],
                    None,
                    None,
                    None,
                );
            }
        }
        if let Some(committed) = record.committed.clone() {
            if let Some(envelope) = committed.get("envelope").cloned() {
                if envelope.is_object() {
                    if let Ok(envelope) = serde_json::from_value::<ErrorEnvelope>(envelope) {
                        return envelope;
                    }
                }
            }
            if committed.get("ok").is_some()
                && committed.get("operation").is_some()
                && committed.get("schema_version").is_some()
            {
                if let Ok(envelope) = serde_json::from_value::<ErrorEnvelope>(committed) {
                    return envelope;
                }
            }
        }
    }
    let mut error = StageError::new(
        ErrorCode::DaemonStateStale,
        Phase::Report,
        format!("operation '{operation}' was interrupted before a terminal outcome was recorded"),
    );
    let mut details = json!({
        "key": key,
        "operation": operation,
        "status": "failed",
        "recoverable": false,
        "interrupted": true,
    });
    if let (Some(record), Some(object)) = (record, details.as_object_mut()) {
        object.insert(String::from("op_id"), json!(record.op_id));
    }
    error.details = details;
    inner.failure_envelope(operation, request, run_id, vec![error], None, None, None)
}

fn resolve_interrupted_mutation_envelope(
    inner: &DaemonInner,
    journal: &Journal,
    pending: &stage_engine::journal::PendingMutation,
) -> Result<Value, StageError> {
    let operation = &pending.scope.op;
    let request = synthetic_request(operation);
    let record = journal.idempotency_record(&pending.scope)?;
    if let Some(record) = record {
        if let Some(committed) = record.committed.clone() {
            if let Some(envelope) = committed.get("envelope").cloned() {
                if envelope.is_object() {
                    return Ok(envelope);
                }
            }
            if committed.get("ok").is_some()
                && committed.get("operation").is_some()
                && committed.get("schema_version").is_some()
            {
                return Ok(committed);
            }
            if operation == "runs.start" {
                if let Ok(outcome) =
                    serde_json::from_value::<stage_engine::engine::LowLevelRunOutcome>(committed)
                {
                    let run_id = if record.run_id.is_empty() {
                        pending.run_id.clone().unwrap_or_default()
                    } else {
                        record.run_id.clone()
                    };
                    if let Ok(finished) = low_level_finished(&run_id, &outcome) {
                        return Ok(api::envelope_json(&finished.envelope));
                    }
                }
            }
        }
        let envelope = recorded_failure_envelope(
            inner,
            operation,
            &request,
            pending.run_id.clone(),
            Some(&record),
            &pending.scope.key,
        );
        return Ok(api::envelope_json(&envelope));
    }
    let envelope = recorded_failure_envelope(
        inner,
        operation,
        &request,
        pending.run_id.clone(),
        None,
        &pending.scope.key,
    );
    Ok(api::envelope_json(&envelope))
}

fn modes_report_value(inner: &DaemonInner) -> Value {
    let mut entries = Vec::new();
    let mut available = Vec::new();
    for mode in ModeId::ALL {
        let Ok(bundle) = (inner.factory)(*mode) else {
            continue;
        };
        let observation = bundle.mode.observation();
        let mut value = serde_json::to_value(&observation).unwrap_or_else(|_| json!({}));
        if let Some(object) = value.as_object_mut() {
            object.insert(String::from("id"), json!(mode.as_str()));
            object.insert(String::from("mode"), json!(mode.as_str()));
            if let Some(capabilities) = object.get("capabilities").cloned() {
                object.insert(String::from("capability_results"), capabilities);
            }
        }
        if observation.available {
            available.push(mode.as_str());
        }
        entries.push(value);
    }
    json!({
        "schema_version": 1,
        "mode_contract_version": stage_core::mode::MODE_CONTRACT_VERSION,
        "capability_catalog_version": stage_core::mode::CAPABILITY_CATALOG_VERSION,
        "probed": true,
        "available_modes": available,
        "modes": entries,
    })
}

pub fn modes_summary(inner: &DaemonInner) -> Value {
    let report = modes_report_value(inner);
    json!({
        "available": report["available_modes"],
        "modes": report["modes"],
    })
}

fn any_engine(inner: &DaemonInner) -> Result<stage_engine::engine::Engine, StageError> {
    for mode in [ModeId::Twin, ModeId::Shadow, ModeId::Bare] {
        if let Ok(engine) = inner.engine_for(mode) {
            return Ok(engine);
        }
    }
    Err(StageError::new(
        ErrorCode::CapabilityModeUnavailable,
        Phase::Preflight,
        "no platform backend is available",
    ))
}

fn engine_for_runtime(
    inner: &DaemonInner,
    stage: &str,
) -> Result<(ModeId, stage_engine::engine::Engine), StageError> {
    let probe_engine = any_engine(inner)?;
    let runtime = probe_engine.lifecycle_status(stage)?;
    let mode = runtime.mode().unwrap_or(probe_engine.platform().mode_id());
    let engine = inner.engine_for(mode)?;
    Ok((mode, engine))
}

fn find_handle(inner: &DaemonInner, run_id: &str) -> Option<Arc<RunHandle>> {
    let runs = inner
        .runs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(handle) = runs.get(run_id) {
        return Some(handle.clone());
    }
    drop(runs);
    let aliases = inner
        .run_aliases
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    aliases.get(run_id).cloned()
}

fn remember_run(inner: &DaemonInner, handle: Arc<RunHandle>) {
    {
        let mut runs = inner
            .runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        runs.insert(handle.meta.run_id.clone(), handle);
    }
    prune_run_state(inner);
}

fn prune_run_state(inner: &DaemonInner) {
    let max_handles = inner.config.limits.max_runs.max(8) * 4;
    let live_ids = {
        let mut runs = inner
            .runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if runs.len() > max_handles {
            let mut removable: Vec<(u64, String)> = runs
                .iter()
                .filter(|(_, item)| item.is_finished())
                .map(|(id, item)| (item.meta.started_at_unix, id.clone()))
                .collect();
            removable.sort();
            let drop_count = runs.len().saturating_sub(max_handles);
            for (_, id) in removable.into_iter().take(drop_count) {
                runs.remove(&id);
            }
        }
        runs.keys().cloned().collect::<BTreeSet<String>>()
    };
    let max_aliases = max_handles.saturating_mul(4).max(32);
    let mut aliases = inner
        .run_aliases
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    aliases.retain(|child_id, handle| {
        child_id != &handle.meta.run_id && live_ids.contains(&handle.meta.run_id)
    });
    if aliases.len() > max_aliases {
        let drop_count = aliases.len() - max_aliases;
        let keys: Vec<String> = aliases.keys().take(drop_count).cloned().collect();
        for key in keys {
            aliases.remove(&key);
        }
    }
}

fn next_run_id(inner: &DaemonInner, seed: &str) -> String {
    let seq = inner.run_counter.fetch_add(1, Ordering::SeqCst);
    let now = inner.now();
    stage_core::evidence_v2::new_run_id(now, &format!("{seed}-{seq}"))
}

fn next_op_id(inner: &DaemonInner, prefix: &str) -> String {
    let seq = inner.run_counter.fetch_add(1, Ordering::SeqCst);
    format!("op-{}-{}-{seq}", prefix, inner.now())
}

#[expect(
    clippy::too_many_arguments,
    reason = "stage event emission mirrors EventV2 stage event fields"
)]
fn emit_stage_event(
    inner: &DaemonInner,
    request: &RpcRequest,
    event_type: &str,
    stage: &str,
    mode: Option<&str>,
    ok: bool,
    message: impl Into<String>,
    data: Value,
    error: Option<&StageError>,
) -> Result<EventV2, StageError> {
    let mut event = EventV2::new(inner.now(), 0, event_type, EventCategoryV2::Stage, message)
        .with_stage(Some(stage.to_owned()))
        .with_mode(mode.map(str::to_owned))
        .with_actor(request.owner.clone())
        .with_ok(ok)
        .with_action(Some(String::from(event_type)))
        .with_correlation(request.correlation_id.clone(), request.request_id.clone())
        .with_data(data);
    if let Some(error) = error {
        event = event.with_error(error);
    }
    inner.emit_event(event)
}

#[expect(
    clippy::too_many_arguments,
    reason = "run event emission mirrors EventV2 run event fields"
)]
fn emit_run_event(
    inner: &DaemonInner,
    request: &RpcRequest,
    event_type: &str,
    stage: &str,
    mode: Option<&str>,
    run_id: &str,
    ok: bool,
    message: impl Into<String>,
    data: Value,
    error: Option<&StageError>,
) -> Result<EventV2, StageError> {
    let mut event = EventV2::new(inner.now(), 0, event_type, EventCategoryV2::Run, message)
        .with_stage(Some(stage.to_owned()))
        .with_mode(mode.map(str::to_owned))
        .with_run(Some(run_id.to_owned()), None)
        .with_ok(ok)
        .with_actor(request.owner.clone())
        .with_action(Some(String::from(event_type)))
        .with_correlation(request.correlation_id.clone(), request.request_id.clone())
        .with_data(data);
    if let Some(error) = error {
        event = event.with_error(error);
    }
    inner.emit_event(event)
}

fn envelope_from_stored(value: &Value) -> Option<ErrorEnvelope> {
    if let Some(envelope) = value.get("envelope").filter(|item| item.is_object()) {
        return serde_json::from_value::<ErrorEnvelope>(envelope.clone()).ok();
    }
    if value.get("ok").is_some()
        && value.get("operation").is_some()
        && value.get("schema_version").is_some()
    {
        return serde_json::from_value::<ErrorEnvelope>(value.clone()).ok();
    }
    None
}

fn replay_stored_response(
    inner: &Arc<DaemonInner>,
    stored: Value,
    request: &RpcRequest,
) -> DaemonResponse {
    let detached_run_id = {
        let ok = stored.get("ok").and_then(Value::as_bool) == Some(true);
        let result = stored.get("result").cloned().unwrap_or(Value::Null);
        if ok && result.get("state").and_then(Value::as_str) == Some("running") {
            result
                .get("run_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        } else {
            None
        }
    };
    if let Some(run_id) = detached_run_id {
        if let Some(handle) = find_handle(inner, &run_id) {
            if let Some(finished) = handle.snapshot() {
                return inner.finalize_response(request.id.clone(), finished.envelope, true);
            }
        } else if let Some(view) = persisted_run_view(inner, &run_id) {
            let state = view
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if state != "running" {
                if let Some(envelope) = view.get("envelope").and_then(envelope_from_stored) {
                    if !envelope.errors.is_empty() {
                        return inner.finalize_response(request.id.clone(), envelope, true);
                    }
                }
                let mut error = StageError::new(
                    ErrorCode::DaemonStateStale,
                    Phase::Report,
                    format!(
                        "reconciled run '{run_id}' ended in state '{state}' after daemon restart; inspect runs.show/events before retrying"
                    ),
                );
                error.details = json!({
                    "run_id": run_id,
                    "state": state,
                    "result": view.get("result"),
                    "reconciled": true,
                });
                let envelope = inner.failure_envelope(
                    request.op.as_str(),
                    request,
                    Some(run_id),
                    vec![error],
                    None,
                    None,
                    Some(view),
                );
                return inner.finalize_response(request.id.clone(), envelope, true);
            }
        }
    }
    let envelope = serde_json::from_value::<ErrorEnvelope>(stored).unwrap_or_else(|parse_error| {
        let mut error = StageError::new(
            ErrorCode::DaemonStateStale,
            Phase::Report,
            format!("stored replay response is unreadable: {parse_error}"),
        );
        error.details = json!({"status": "failed", "recoverable": false});
        inner.failure_envelope(
            request.op.as_str(),
            request,
            None,
            vec![error],
            None,
            None,
            None,
        )
    });
    inner.finalize_response(request.id.clone(), envelope, true)
}

pub fn dispatch(inner: &Arc<DaemonInner>, request: &RpcRequest, peer_uid: u32) -> DaemonResponse {
    let Some(descriptor) = api::operation(&request.op) else {
        let envelope = inner.failure_envelope(
            &request.op,
            request,
            None,
            vec![api::unknown_op_error(&request.op)],
            None,
            None,
            None,
        );
        return finish_response(inner, request, envelope);
    };
    if descriptor.policy.human_only() {
        let code = match descriptor.name {
            "sip.set" => ErrorCode::PolicySipMutationForbidden,
            "helper.apply" | "helper.restore_trim" => ErrorCode::PolicyHelperOpUnapproved,
            _ => ErrorCode::PolicyApprovalRequired,
        };
        let message = match descriptor.name {
            "sip.set" => String::from("Stage never changes SIP; use manual RecoveryOS steps"),
            "helper.apply" | "helper.restore_trim" => {
                String::from("helper operations require the guarded local helper boundary")
            }
            _ => format!(
                "operation '{}' requires a human local-TTY approval decision and is excluded from agent RPC/MCP",
                descriptor.name
            ),
        };
        let mut error = request_error(code, message);
        error.details = json!({
            "operation": descriptor.name,
            "policy": "human_only",
            "mcp_exposed": false,
        });
        let envelope = inner.failure_envelope(
            descriptor.name,
            request,
            None,
            vec![error],
            None,
            None,
            None,
        );
        return finish_response(inner, request, envelope);
    }
    if let Err(reason) = api::validate_params(descriptor, &request.params) {
        let mut error = request_error(ErrorCode::RequestInvalid, reason.clone());
        error.details = json!({"operation": descriptor.name, "reason": reason});
        let envelope = inner.failure_envelope(
            descriptor.name,
            request,
            None,
            vec![error],
            None,
            None,
            None,
        );
        return finish_response(inner, request, envelope);
    }
    if descriptor.policy.requires_owner() && request.owner.is_none() {
        let mut error = request_error(
            ErrorCode::PolicyLeaseOwnerMismatch,
            format!(
                "mutating operation '{}' requires an owner identity",
                descriptor.name
            ),
        );
        error.details = json!({"operation": descriptor.name, "required": "owner"});
        let envelope = inner.failure_envelope(
            descriptor.name,
            request,
            None,
            vec![error],
            None,
            None,
            None,
        );
        return finish_response(inner, request, envelope);
    }
    if is_engine_admission_operation(descriptor.name) {
        if let Err(error) = ensure_recovered_for_admission(inner, descriptor.name) {
            let envelope = inner.failure_envelope(
                descriptor.name,
                request,
                None,
                vec![error],
                None,
                None,
                None,
            );
            return finish_response(inner, request, envelope);
        }
    }
    let params_hash = canonical_params_hash(&request.params);
    let is_mutation = descriptor.policy.requires_owner();
    if !is_mutation {
        let envelope = envelope_from_result(
            inner,
            descriptor,
            request,
            execute_op(inner, descriptor, request, None, &params_hash),
        );
        return finish_response(inner, request, envelope);
    }
    let scope = request
        .idempotency_key
        .as_deref()
        .filter(|item| !item.trim().is_empty())
        .map(|key| IdempotencyScope::new(peer_uid, descriptor.name, key));
    if let Some(scope) = &scope {
        let _guard = match acquire_inflight(inner, scope) {
            Ok(guard) => guard,
            Err(error) => {
                let envelope = inner.failure_envelope(
                    descriptor.name,
                    request,
                    None,
                    vec![error],
                    None,
                    None,
                    None,
                );
                return finish_response(inner, request, envelope);
            }
        };
        if engine_ledger_operation(descriptor.name, request) {
            if descriptor.name != "tests.run" {
                let journal = Journal::new(inner.roots.journal_path());
                match journal.idempotency_record(scope) {
                    Ok(Some(record)) => {
                        if record.params_hash != params_hash {
                            let envelope = idempotency_conflict_envelope(
                                inner,
                                request,
                                scope,
                                &params_hash,
                                &record,
                            );
                            return finish_response(inner, request, envelope);
                        }
                        return replay_journal_record(inner, scope, &record, request);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        let envelope = inner.failure_envelope(
                            descriptor.name,
                            request,
                            None,
                            vec![error],
                            None,
                            None,
                            None,
                        );
                        return finish_response(inner, request, envelope);
                    }
                }
            }
            let envelope = envelope_from_result(
                inner,
                descriptor,
                request,
                execute_op(inner, descriptor, request, Some(scope), &params_hash),
            );
            return finish_response(inner, request, envelope);
        }
        // Non-engine mutations use the same typed journal ledger with write-ahead intent.
        let journal = Journal::new(inner.roots.journal_path());
        match journal.mutation_begin(scope, &params_hash, inner.now()) {
            Ok(MutationBegin::Replay(stored)) => {
                return replay_stored_response(inner, stored, request);
            }
            Ok(MutationBegin::Pending { .. }) => {
                let mut error = StageError::new(
                    ErrorCode::DaemonStateStale,
                    Phase::Preflight,
                    format!(
                        "operation '{}' with idempotency key '{}' is incomplete; recovery is required before retry",
                        descriptor.name, scope.key
                    ),
                );
                error.details = json!({
                    "key": scope.key,
                    "operation": descriptor.name,
                    "status": "failed",
                    "recoverable": false,
                    "incomplete": true,
                });
                let envelope = inner.failure_envelope(
                    descriptor.name,
                    request,
                    None,
                    vec![error],
                    None,
                    None,
                    None,
                );
                return finish_response(inner, request, envelope);
            }
            Ok(MutationBegin::Execute { .. }) => {}
            Err(error) => {
                let envelope = inner.failure_envelope(
                    descriptor.name,
                    request,
                    None,
                    vec![error],
                    None,
                    None,
                    None,
                );
                return finish_response(inner, request, envelope);
            }
        }
        let result = execute_op(inner, descriptor, request, Some(scope), &params_hash);
        let envelope = envelope_from_result(inner, descriptor, request, result);
        let response = inner.finalize_response(request.id.clone(), envelope, false);
        if let Err(error) =
            journal.mutation_complete(scope, response.as_value().clone(), inner.now())
        {
            let failure = inner.failure_envelope(
                descriptor.name,
                request,
                None,
                vec![error],
                None,
                None,
                None,
            );
            return finish_response(inner, request, failure);
        }
        return response;
    }
    let envelope = envelope_from_result(
        inner,
        descriptor,
        request,
        execute_op(inner, descriptor, request, None, &params_hash),
    );
    finish_response(inner, request, envelope)
}

fn finish_response(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    envelope: ErrorEnvelope,
) -> DaemonResponse {
    inner.finalize_response(request.id.clone(), envelope, false)
}

fn envelope_from_result(
    inner: &Arc<DaemonInner>,
    descriptor: &OperationDescriptor,
    request: &RpcRequest,
    result: Result<ErrorEnvelope, StageError>,
) -> ErrorEnvelope {
    match result {
        Ok(envelope) => envelope,
        Err(error) => inner.failure_envelope(
            descriptor.name,
            request,
            None,
            vec![error],
            None,
            None,
            None,
        ),
    }
}

fn engine_ledger_operation(operation: &str, request: &RpcRequest) -> bool {
    match operation {
        "tests.run" => !is_matrix_tests_run(request),
        "runs.start" | "stages.up" | "stages.down" => true,
        _ => false,
    }
}

fn is_matrix_tests_run(request: &RpcRequest) -> bool {
    request
        .params
        .get("modes")
        .and_then(Value::as_array)
        .map(|modes| modes.len() > 1)
        .unwrap_or(false)
}

fn idempotency_conflict_envelope(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    scope: &IdempotencyScope,
    params_hash: &str,
    record: &JournalIdempotencyRecord,
) -> ErrorEnvelope {
    let mut error = StageError::new(
        ErrorCode::DaemonIdempotencyConflict,
        Phase::Preflight,
        format!(
            "idempotency key '{}' for operation '{}' was already used with different parameters",
            scope.key, scope.op
        ),
    );
    error.details = json!({
        "key": scope.key,
        "operation": scope.op,
        "existing_op_id": record.op_id,
        "params_hash": params_hash,
        "existing_params_hash": record.params_hash,
    });
    let run_id = (!record.run_id.is_empty()).then(|| record.run_id.clone());
    inner.failure_envelope(
        scope.op.as_str(),
        request,
        run_id,
        vec![error],
        None,
        None,
        None,
    )
}

fn finish_replayed_envelope(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    envelope: ErrorEnvelope,
) -> DaemonResponse {
    inner.finalize_response(request.id.clone(), envelope, true)
}

fn replay_journal_record(
    inner: &Arc<DaemonInner>,
    scope: &IdempotencyScope,
    record: &JournalIdempotencyRecord,
    request: &RpcRequest,
) -> DaemonResponse {
    if let Some(committed) = record.committed.clone() {
        if let Some(envelope) = envelope_from_stored(&committed) {
            return inner.finalize_response(request.id.clone(), envelope, true);
        }
        if scope.op == "runs.start" {
            if let Ok(outcome) = serde_json::from_value::<stage_engine::engine::LowLevelRunOutcome>(
                committed.clone(),
            ) {
                let run_id = if record.run_id.is_empty() {
                    outcome.run_id.clone()
                } else {
                    record.run_id.clone()
                };
                if let Ok(finished) = low_level_finished(&run_id, &outcome) {
                    return finish_replayed_envelope(inner, request, finished.envelope);
                }
            }
        }
        let envelope = inner.success_envelope(scope.op.as_str(), request, None, committed);
        return finish_replayed_envelope(inner, request, envelope);
    }
    if let Some(failed) = record.failed.clone() {
        let mut error =
            serde_json::from_value::<StageError>(failed).unwrap_or_else(|parse_error| {
                let mut error = StageError::new(
                    ErrorCode::DaemonStateStale,
                    Phase::Report,
                    format!("recorded failure outcome is unreadable: {parse_error}"),
                );
                error.details = json!({"status": "failed", "recoverable": false});
                error
            });
        error.details = json!({
            "key": scope.key,
            "operation": scope.op,
            "op_id": record.op_id,
            "status": "failed",
            "recoverable": false,
        });
        let run_id = (!record.run_id.is_empty()).then(|| record.run_id.clone());
        let envelope = inner.failure_envelope(
            scope.op.as_str(),
            request,
            run_id,
            vec![error],
            None,
            None,
            None,
        );
        return finish_replayed_envelope(inner, request, envelope);
    }
    if matches!(scope.op.as_str(), "tests.run" | "runs.start") && !record.run_id.is_empty() {
        if let Some(handle) = find_handle(inner, &record.run_id) {
            if let Some(finished) = handle.snapshot() {
                return finish_replayed_envelope(inner, request, finished.envelope);
            }
            let envelope = inner.success_envelope(
                scope.op.as_str(),
                request,
                Some(record.run_id.clone()),
                json!({
                    "run_id": record.run_id,
                    "state": "running",
                    "event_seq": handle.event_seq.load(Ordering::SeqCst),
                    "operation": scope.op,
                }),
            );
            return finish_replayed_envelope(inner, request, envelope);
        }
    }
    let mut error = StageError::new(
        ErrorCode::DaemonStateStale,
        Phase::Preflight,
        format!(
            "operation '{}' with idempotency key '{}' is incomplete; recovery is required before retry",
            scope.op, scope.key
        ),
    );
    error.details = json!({
        "key": scope.key,
        "operation": scope.op,
        "status": "failed",
        "recoverable": false,
        "incomplete": true,
    });
    let envelope = inner.failure_envelope(
        scope.op.as_str(),
        request,
        None,
        vec![error],
        None,
        None,
        None,
    );
    finish_replayed_envelope(inner, request, envelope)
}

struct InflightGuard<'a> {
    inner: &'a Arc<DaemonInner>,
    scope: String,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let mut inflight = self
            .inner
            .inflight_mutations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inflight.remove(&self.scope);
        self.inner.inflight_cond.notify_all();
    }
}

fn acquire_inflight<'a>(
    inner: &'a Arc<DaemonInner>,
    scope: &IdempotencyScope,
) -> Result<InflightGuard<'a>, StageError> {
    let scope = scope.ledger_key();
    let scope = scope.as_str();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut inflight = inner
        .inflight_mutations
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    loop {
        if !inflight.contains(scope) {
            inflight.insert(scope.to_owned());
            return Ok(InflightGuard {
                inner,
                scope: scope.to_owned(),
            });
        }
        let now = Instant::now();
        if now >= deadline {
            let mut error = StageError::new(
                ErrorCode::DaemonBusy,
                Phase::Preflight,
                "idempotent mutation with this key is still in flight",
            );
            error.details = json!({"retryable": true});
            return Err(error);
        }
        let remaining = deadline.saturating_duration_since(now);
        let (next, _) = inner
            .inflight_cond
            .wait_timeout(inflight, remaining)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inflight = next;
    }
}

fn execute_op(
    inner: &Arc<DaemonInner>,
    descriptor: &OperationDescriptor,
    request: &RpcRequest,
    scope: Option<&IdempotencyScope>,
    params_hash: &str,
) -> Result<ErrorEnvelope, StageError> {
    let result = match descriptor.name {
        "modes.list" => handle_modes_list(inner, request),
        "plan.resolve" => handle_plan_resolve(inner, request),
        "doctor" => handle_doctor(inner, request),
        "daemon.health" => handle_health(inner, request),
        "daemon.metrics" => handle_metrics(inner, request),
        "logs.tail" => handle_logs_tail(inner, request),
        "stages.list" => handle_stages_list(inner, request),
        "stages.show" => handle_stages_show(inner, request),
        "leases.status" => handle_leases_status(inner, request),
        "stages.up" => handle_stages_up(inner, request, scope, params_hash),
        "stages.down" => handle_stages_down(inner, request, false, scope, params_hash),
        "stages.reset" => handle_stages_down(inner, request, true, scope, params_hash),
        "tests.run" => handle_tests_run(inner, request, scope),
        "runs.start" => handle_runs_start(inner, request, scope, params_hash),
        "runs.wait" => handle_runs_wait(inner, request),
        "runs.cancel" => handle_runs_cancel(inner, request),
        "runs.list" => handle_runs_list(inner, request),
        "runs.show" => handle_runs_show(inner, request),
        "shots.capture" => handle_shot(inner, request),
        "input.click" | "input.move" | "input.drag" | "input.type" | "input.key"
        | "input.combo" => handle_input(inner, descriptor, request),
        "events.list" => handle_events_list(inner, request),
        "evidence.list" => handle_evidence_list(inner, request),
        "evidence.show" => handle_evidence_show(inner, request),
        "evidence.export" => handle_evidence_export(inner, request),
        "approvals.list" => handle_approvals_list(inner, request),
        "approvals.request" => handle_approvals_request(inner, request),
        other => Err(request_error(
            ErrorCode::RequestUnknownOp,
            format!("operation '{other}' is not implemented"),
        )),
    };
    if is_engine_admission_operation(descriptor.name) {
        let boundary = match &result {
            Ok(envelope) => envelope.errors.iter().find_map(|error| {
                error
                    .durable_write
                    .as_ref()
                    .map(|write| write.boundary.clone())
            }),
            Err(error) => error
                .durable_write
                .as_ref()
                .map(|write| write.boundary.clone()),
        };
        stage_core::error::best_effort(
            refresh_pending_recovery(inner, boundary.as_deref()),
            "daemon.execute_op_refresh_pending_recovery",
        );
    }
    result
}

fn handle_modes_list(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let report = modes_report_value(inner);
    if let Some(mode_text) = request.params.get("mode").and_then(Value::as_str) {
        let mode = parse_mode(mode_text)?;
        let entry = report
            .get("modes")
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item.get("id").and_then(Value::as_str) == Some(mode.as_str()))
            });
        match entry {
            Some(entry) if entry.get("available").and_then(Value::as_bool) == Some(true) => {}
            Some(entry) => {
                let code = entry
                    .get("reason_code")
                    .and_then(Value::as_str)
                    .and_then(ErrorCode::from_code)
                    .unwrap_or(ErrorCode::CapabilityModeUnavailable);
                let message = entry
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("mode {mode} is unavailable"));
                let mut error = StageError::new(code, Phase::Preflight, message);
                error.details = json!({"mode": mode, "status": entry.get("status")});
                return Ok(inner.failure_envelope(
                    "modes.list",
                    request,
                    None,
                    vec![error],
                    None,
                    None,
                    Some(report),
                ));
            }
            None => {
                return Err(request_error(
                    ErrorCode::CapabilityModeUnavailable,
                    format!("mode {mode} contract metadata is unavailable"),
                ));
            }
        }
    }
    Ok(inner.success_envelope("modes.list", request, None, report))
}

fn handle_plan_resolve(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let loaded = load_manifest(inner, &request.params)?;
    let outcome = build_plan_for(&loaded, &request.params, None)?;
    let plan_value = serde_json::to_value(&outcome.plan).unwrap_or(Value::Null);
    let mode = outcome
        .plan
        .requested
        .modes
        .first()
        .map(|item| item.to_string());
    if outcome.errors.is_empty() {
        Ok(inner.success_envelope("plan.resolve", request, None, plan_value))
    } else {
        let descriptor = api::operation("plan.resolve");
        let run_id = String::new();
        let mut ctx = api::context_for("plan.resolve", request, &run_id);
        ctx.mode = mode;
        let envelope = ErrorEnvelope::failure_with(
            ctx,
            outcome.errors,
            CleanupReport::not_required(),
            PartialState::none(),
            Vec::new(),
            stage_core::error::EvidenceRef::default(),
            Some(plan_value),
        )
        .with_protocol(PROTOCOL_VERSION, request.id.clone());
        let _ = descriptor;
        Ok(envelope)
    }
}

fn handle_doctor(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let offline = request
        .params
        .get("offline")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mode = match request.params.get("mode").and_then(Value::as_str) {
        Some(text) => Some(parse_mode(text)?),
        None => None,
    };
    let mut checks = Vec::new();
    match load_manifest(inner, &request.params) {
        Ok(_) => checks.push(DoctorCheck::pass(
            "config.stagefile",
            "config",
            "Stagefile discovered and valid",
        )),
        Err(error) => checks.push(DoctorCheck::warn(
            "config.stagefile",
            "config",
            Some(error.code),
            error.message.clone(),
            None,
        )),
    }
    let now_unix = inner.now();
    match HostLease::new(inner.roots.host_lease_path()).inspect() {
        Ok(info) if info.stale => {
            let detail = match &info.holder {
                Some(holder) => format!(
                    "stale host lease record held by {} for operation {} (pid {}, claim_held={})",
                    holder.owner, holder.op_id, holder.pid, info.claim_held
                ),
                None => format!(
                    "stale or unreadable host lease metadata present (claim_held={})",
                    info.claim_held
                ),
            };
            checks.push(
                DoctorCheck::fail_summary(
                    "lease.state",
                    "runtime",
                    ErrorCode::DaemonRecoveryRequired,
                    detail,
                    "Restore write access and retry the operation; staged reconciles the stale lease in-process. Never force-release another owner's lease.",
                )
                .with_details(serde_json::to_value(&info).unwrap_or(Value::Null)),
            );
        }
        Ok(info) if info.claim_held || info.holder.is_some() => {
            let message = match &info.holder {
                Some(holder) if now_unix > holder.expires_at_unix => format!(
                    "host lease holder alive past TTL: {} held by {} until {}",
                    holder.op_id, holder.owner, holder.expires_at_unix
                ),
                Some(holder) => format!(
                    "host lease held by {} by live flock until {}",
                    holder.owner, holder.expires_at_unix
                ),
                None => {
                    String::from("host lease claim held by live flock; holder metadata unreadable")
                }
            };
            checks.push(
                DoctorCheck::warn(
                    "lease.state",
                    "runtime",
                    Some(ErrorCode::PolicyLeaseConflict),
                    message,
                    None,
                )
                .with_details(json!({
                    "inspection": serde_json::to_value(&info).unwrap_or(Value::Null),
                    "past_ttl": info.holder.as_ref().is_some_and(|holder| now_unix > holder.expires_at_unix),
                    "now_unix": now_unix,
                })),
            );
        }
        Ok(info) => checks.push(
            DoctorCheck::pass("lease.state", "runtime", "host lease is free")
                .with_details(serde_json::to_value(&info).unwrap_or(Value::Null)),
        ),
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "lease.state",
            "runtime",
            ErrorCode::HostIoError,
            error.message.clone(),
            "inspect lease files and recover the daemon",
        )),
    }
    let stale_locks: Vec<RuntimeLockInspection> = inspect_runtime_locks(&inner.roots.runtime_root)
        .into_iter()
        .filter(|lock| lock.stale || lock.problem.is_some())
        .collect();
    if stale_locks.is_empty() {
        checks.push(
            DoctorCheck::pass(
                "locks.state",
                "runtime",
                "stage and workspace locks are free",
            )
            .with_details(json!({"stale_locks": []})),
        );
    } else {
        let names: Vec<String> = stale_locks.iter().map(|lock| lock.file.clone()).collect();
        checks.push(
            DoctorCheck::fail_summary(
                "locks.state",
                "runtime",
                ErrorCode::DaemonRecoveryRequired,
                format!(
                    "{} stale lock file(s) without an active operation: {}",
                    stale_locks.len(),
                    names.join(", ")
                ),
                "Restore write access and retry the operation; staged reconciles stale locks in-process. Do not remove locks held by an active operation.",
            )
            .with_details(json!({"stale_locks": stale_locks})),
        );
    }
    match inner.events.validate_all().and_then(|()| {
        inner
            .events
            .read_after(None, &EventFilter::default(), Some(1), 200)
    }) {
        Ok(page) => checks.push(DoctorCheck::pass(
            "events.parse",
            "events",
            format!(
                "event log readable; retained floor {} last seq {}",
                page.retained_from_seq,
                inner.events.last_seq()
            ),
        )),
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "events.parse",
            "events",
            error.code,
            error.message.clone(),
            "inspect event log state and recover",
        )),
    }
    match stage_core::evidence_v2::list_bundles(&inner.roots.evidence_root) {
        Ok(bundles) => {
            let unverified = bundles.iter().filter(|item| !item.verified).count();
            if unverified == 0 {
                checks.push(DoctorCheck::pass(
                    "evidence.inventory",
                    "evidence",
                    format!("{} sealed evidence bundle(s) verified", bundles.len()),
                ));
            } else {
                checks.push(DoctorCheck::fail_summary(
                    "evidence.inventory",
                    "evidence",
                    ErrorCode::HarnessEvidenceIntegrityFailed,
                    format!("{unverified} evidence bundle(s) failed verification"),
                    "inspect evidence integrity and restore from a trusted copy",
                ));
            }
        }
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "evidence.inventory",
            "evidence",
            error.code,
            error.message.clone(),
            "inspect evidence root permissions",
        )),
    }
    let modes = modes_report_value(inner);
    let available = modes
        .get("available_modes")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or(0);
    if available > 0 {
        checks.push(DoctorCheck::pass(
            "modes.probe",
            "mode",
            format!("{available} mode(s) available from observed platform facts"),
        ));
    } else {
        checks.push(DoctorCheck::fail_summary(
            "modes.probe",
            "mode",
            ErrorCode::CapabilityModeUnavailable,
            "no mode backend is available",
            "verify the selected platform backend",
        ));
    }
    let recovery = inner
        .recovery_summary
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let recovered_count = recovery
        .get("recovered_operations")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or(0);
    match pending_recovery_snapshot(inner) {
        Ok(pending) if pending.is_empty() => checks.push(
            DoctorCheck::pass(
                "recovery.state",
                "runtime",
                format!(
                    "daemon restart recovery reconciled {recovered_count} operations; no pending recovery operations"
                ),
            )
            .with_details(json!({"pending_operations": [], "recovery_required": false})),
        ),
        Ok(pending) => {
            let summary = pending
                .iter()
                .map(|item| format!("{} on stage {}", item.op_id, item.stage))
                .collect::<Vec<_>>()
                .join(", ");
            checks.push(
                DoctorCheck::fail(
                    "recovery.state",
                    "runtime",
                    ErrorCode::DaemonRecoveryRequired,
                    format!(
                        "{} pending recovery operation(s): {summary}",
                        pending.len()
                    ),
                    Remediation::for_code(
                        ErrorCode::DaemonRecoveryRequired,
                        "Restore write access for the failing boundary, then retry an operation or run recovery; staged reconciles pending operations in-process before admitting new work.",
                    ),
                )
                .with_details(json!({
                    "pending_operations": pending,
                    "recovery_required": true,
                })),
            );
        }
        Err(error) => checks.push(DoctorCheck::fail_summary(
            "recovery.state",
            "runtime",
            error.code,
            error.message.clone(),
            "inspect journal state and restore write access before retrying",
        )),
    }
    let mut diagnostic_checks: Vec<DoctorCheck> = Vec::new();
    let (health_runtimes, probe_engine) = match any_engine(inner) {
        Ok(engine) => match engine.lifecycle_stages() {
            Ok(runtimes) => (runtimes, Some(engine)),
            Err(error) => {
                diagnostic_checks.push(DoctorCheck::fail_summary(
                    "journal.state",
                    "runtime",
                    error.code,
                    format!(
                        "engine/journal lifecycle state could not be read: {}",
                        error.message
                    ),
                    "Inspect journal state, restore write access, and recover pending operations before retrying.",
                ));
                (Vec::new(), Some(engine))
            }
        },
        Err(error) => {
            diagnostic_checks.push(DoctorCheck::fail_summary(
                "journal.state",
                "runtime",
                error.code,
                format!(
                    "engine/journal lifecycle state could not be read: {}",
                    error.message
                ),
                "Verify the selected platform backend and journal state.",
            ));
            (Vec::new(), None)
        }
    };
    checks.extend(diagnostic_checks);
    if health_runtimes.is_empty() {
        checks.push(
            DoctorCheck::pass("session.state", "runtime", "no stage session is active")
                .with_details(json!({"present": false, "tainted": []})),
        );
        checks.push(
            DoctorCheck::pass("viewer.state", "runtime", "no persistent viewer is active")
                .with_details(json!({"wanted": false, "connected": false})),
        );
    } else {
        let mut taints = Vec::new();
        let mut present = false;
        let mut viewer_wanted = false;
        let mut viewer_connected = false;
        let mut viewer_probe_failures: Vec<(String, StageError)> = Vec::new();
        let mut stage_views = Vec::new();
        for runtime in &health_runtimes {
            let active = matches!(
                runtime.state,
                stage_core::lifecycle::StageState::Ready
                    | stage_core::lifecycle::StageState::Running
            );
            present |= active;
            viewer_wanted |= active;
            let mut connected =
                active && runtime.viewer().generation > 0 && runtime.viewer().owner_pid.is_some();
            let mut probe_error: Option<String> = None;
            if connected {
                if let Some(engine) = probe_engine.as_ref() {
                    let mode = runtime
                        .mode()
                        .unwrap_or_else(|| engine.platform().mode_id());
                    let ctx = OpContext::new(
                        "doctor-viewer-probe",
                        "doctor-viewer-probe",
                        runtime.stage.clone(),
                        mode,
                        inner.roots.run_root_base.join("doctor-viewer-probe"),
                    );
                    let binding = ViewerBinding {
                        generation: runtime.viewer().generation,
                        owner_pid: runtime.viewer().owner_pid.unwrap_or(0),
                        connected_since: runtime.viewer().connected_since.unwrap_or(0),
                    };
                    match engine.platform().viewer.verify_ready(&ctx, &binding) {
                        Ok(()) => {}
                        Err(error) => {
                            connected = false;
                            probe_error = Some(error.message.clone());
                            viewer_probe_failures.push((runtime.stage.clone(), error));
                        }
                    }
                }
            }
            viewer_connected |= connected;
            taints.extend(runtime.session().taint.iter().cloned());
            stage_views.push(json!({
                "stage": runtime.stage,
                "state": runtime.state.as_str(),
                "session_present": active,
                "viewer_wanted": active,
                "viewer_connected": connected,
                "viewer_generation": runtime.viewer().generation,
                "viewer_probe_error": probe_error,
                "tainted": runtime.session().taint,
            }));
        }
        if taints.is_empty()
            && viewer_probe_failures.is_empty()
            && (!viewer_wanted || viewer_connected)
        {
            checks.push(
                DoctorCheck::pass("session.state", "runtime", "stage session state is healthy")
                    .with_details(json!({
                        "present": present,
                        "tainted": taints,
                        "stages": stage_views,
                    })),
            );
            checks.push(
                DoctorCheck::pass(
                    "viewer.state",
                    "runtime",
                    if viewer_wanted {
                        "persistent viewer is connected"
                    } else {
                        "persistent viewer is not required"
                    },
                )
                .with_details(json!({
                    "wanted": viewer_wanted,
                    "connected": viewer_connected,
                    "stages": stage_views,
                })),
            );
        } else {
            let tainted_details = json!({
                "present": present,
                "tainted": taints,
                "viewer_probe_failures": viewer_probe_failures
                    .iter()
                    .map(|(stage, error)| json!({"stage": stage, "code": error.code.as_str(), "message": error.message}))
                    .collect::<Vec<_>>(),
                "stages": stage_views,
            });
            checks.push(
                DoctorCheck::fail(
                    "session.state",
                    "runtime",
                    ErrorCode::SessionTainted,
                    if taints.is_empty() {
                        format!(
                            "stage session/viewer requires reset ({} viewer probe failure(s))",
                            viewer_probe_failures.len()
                        )
                    } else {
                        format!(
                            "tainted session or dropped viewer requires reset (taints: {})",
                            taints.join(", ")
                        )
                    },
                    Remediation::for_code(
                        ErrorCode::SessionTainted,
                        "Run `stage down` and `stage up` (or `stage reset`) after fixing the viewer/session fault.",
                    ),
                )
                .with_details(tainted_details),
            );
            let (viewer_code, viewer_message) = viewer_probe_failures
                .first()
                .map(|(stage, error)| {
                    (
                        error.code,
                        format!(
                            "persistent viewer probe failed for stage '{stage}': {}",
                            error.message
                        ),
                    )
                })
                .unwrap_or((
                    ErrorCode::ViewerDropped,
                    String::from("persistent viewer is wanted but not connected"),
                ));
            checks.push(
                DoctorCheck::fail(
                    "viewer.state",
                    "runtime",
                    viewer_code,
                    viewer_message,
                    Remediation::for_code(
                        viewer_code,
                        "Reset the stage session; a dropped or unverifiable viewer must not be silently reattached.",
                    ),
                )
                .with_details(json!({
                    "wanted": viewer_wanted,
                    "connected": viewer_connected,
                    "stages": stage_views,
                })),
            );
        }
    }
    let layout_override = request
        .params
        .get("install_layout")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let layout = layout_override.or_else(|| inner.config.install_layout.clone());
    checks.push(stage_install::installer_trust_doctor_check(
        layout.as_deref(),
    ));
    checks.push(DoctorCheck::not_checked(
        "helper.boundary",
        "security",
        "helper/guard identity checks require the local macOS helper boundary",
    ));
    let report = DoctorReport::new(offline, mode, checks);
    let value = report.to_value();
    let failing = report.failing_errors(inner.clock.now_unix_ms());
    if failing.is_empty() {
        Ok(inner.success_envelope("doctor", request, None, value))
    } else {
        Ok(inner.failure_envelope("doctor", request, None, failing, None, None, Some(value)))
    }
}

fn handle_health(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let now = inner.now();
    let mut checks: Vec<Value> = Vec::new();
    let (lease_held, lease_ok, lease_stale, lease_inspection) =
        match HostLease::new(inner.roots.host_lease_path()).inspect() {
            Ok(info) => (
                info.holder.is_some() || info.claim_held,
                true,
                info.stale || (info.claim_held && info.holder_file_corrupt),
                serde_json::to_value(&info).unwrap_or(Value::Null),
            ),
            Err(error) => {
                checks.push(json!({
                    "id": "lease.state",
                    "status": "fail",
                    "code": error.code.as_str(),
                    "message": error.message,
                }));
                (false, false, false, Value::Null)
            }
        };
    let mut journal_ok = true;
    let pending_recovery = match pending_recovery_snapshot(inner) {
        Ok(pending) => pending,
        Err(error) => {
            journal_ok = false;
            checks.push(json!({
                "id": "recovery.state",
                "status": "fail",
                "code": error.code.as_str(),
                "message": error.message,
            }));
            Vec::new()
        }
    };
    let stale_locks: Vec<RuntimeLockInspection> = inspect_runtime_locks(&inner.roots.runtime_root)
        .into_iter()
        .filter(|lock| lock.stale || lock.problem.is_some())
        .collect();
    let active_runs = inner
        .runs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .values()
        .filter(|handle| !handle.is_finished())
        .count();
    let event_ok = match inner.events.validate_all().and_then(|()| {
        inner
            .events
            .read_after(None, &EventFilter::default(), Some(0), 200)
    }) {
        Ok(_) => true,
        Err(error) => {
            checks.push(json!({
                "id": "events.state",
                "status": "fail",
                "code": error.code.as_str(),
                "message": error.message,
            }));
            false
        }
    };
    let recovery = inner
        .recovery_summary
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let mut engine_ok = true;
    let (runtimes, probe_engine) = match any_engine(inner) {
        Ok(engine) => match engine.lifecycle_stages() {
            Ok(runtimes) => (runtimes, Some(engine)),
            Err(error) => {
                engine_ok = false;
                checks.push(json!({
                    "id": "journal.state",
                    "status": "fail",
                    "code": error.code.as_str(),
                    "message": error.message,
                }));
                (Vec::new(), Some(engine))
            }
        },
        Err(error) => {
            engine_ok = false;
            checks.push(json!({
                "id": "journal.state",
                "status": "fail",
                "code": error.code.as_str(),
                "message": error.message,
            }));
            (Vec::new(), None)
        }
    };
    let mut stage_views = Vec::new();
    let mut viewer_wanted = false;
    let mut viewer_connected = false;
    let mut viewer_generation = 0u64;
    let mut viewer_connected_since = None;
    let mut viewer_capture_ok = true;
    let mut viewer_probe_failed = false;
    let mut session_present = false;
    let mut session_login_epoch = None;
    let mut session_taint: Vec<String> = Vec::new();
    let mut stage_state = "down";
    for runtime in &runtimes {
        let state_text = runtime.state.as_str();
        let active = matches!(
            runtime.state,
            stage_core::lifecycle::StageState::Ready | stage_core::lifecycle::StageState::Running
        );
        let viewer = runtime.viewer();
        let mut connected = active && viewer.generation > 0 && viewer.owner_pid.is_some();
        let mut view_capture_ok = connected && viewer.capture_ok;
        let mut probe_error: Option<String> = None;
        if connected {
            if let Some(engine) = probe_engine.as_ref() {
                let mode = runtime
                    .mode()
                    .unwrap_or_else(|| engine.platform().mode_id());
                let ctx = OpContext::new(
                    "health-viewer-probe",
                    "health-viewer-probe",
                    runtime.stage.clone(),
                    mode,
                    inner.roots.run_root_base.join("health-viewer-probe"),
                );
                let binding = ViewerBinding {
                    generation: viewer.generation,
                    owner_pid: viewer.owner_pid.unwrap_or(0),
                    connected_since: viewer.connected_since.unwrap_or(0),
                };
                match engine.platform().viewer.verify_ready(&ctx, &binding) {
                    Ok(()) => {}
                    Err(error) => {
                        connected = false;
                        view_capture_ok = false;
                        viewer_probe_failed = true;
                        probe_error = Some(error.message.clone());
                        checks.push(json!({
                            "id": "viewer.state",
                            "status": "fail",
                            "stage": runtime.stage,
                            "code": error.code.as_str(),
                            "message": error.message,
                        }));
                    }
                }
            }
        }
        if active {
            viewer_wanted = true;
            viewer_connected = connected;
            viewer_generation = viewer.generation;
            viewer_connected_since = viewer.connected_since;
            viewer_capture_ok = view_capture_ok;
            session_present = true;
            session_login_epoch = runtime.session().login_epoch;
            stage_state = state_text;
        }
        if !runtime.session().taint.is_empty() {
            session_taint.extend(runtime.session().taint.clone());
            viewer_capture_ok = false;
            view_capture_ok = false;
            if stage_state == "down" {
                stage_state = state_text;
            }
        }
        stage_views.push(json!({
            "stage": runtime.stage,
            "state": state_text,
            "mode": runtime.mode(),
            "epoch": runtime.epoch,
            "session": {
                "present": active,
                "login_epoch": runtime.session().login_epoch,
                "tainted": runtime.session().taint,
            },
            "viewer": {
                "wanted": active,
                "connected": connected,
                "generation": viewer.generation,
                "owner_pid": viewer.owner_pid,
                "connected_since": viewer.connected_since,
                "capture_ok": view_capture_ok && runtime.session().taint.is_empty(),
                "probe_error": probe_error,
            },
            "last_error": runtime.last_error(),
        }));
    }
    let viewer_reconnecting = viewer_wanted && !viewer_connected;
    let status = if !event_ok || !journal_ok || !engine_ok {
        "unhealthy"
    } else if lease_held
        || !lease_ok
        || lease_stale
        || !pending_recovery.is_empty()
        || !stale_locks.is_empty()
        || viewer_reconnecting
        || viewer_probe_failed
        || !session_taint.is_empty()
    {
        "degraded"
    } else {
        "ok"
    };
    let result = json!({
        "schema_version": 1,
        "status": status,
        "build": env!("CARGO_PKG_VERSION"),
        "protocol_version": PROTOCOL_VERSION,
        "pid": std::process::id(),
        "instance_id": inner.instance_id,
        "backend": inner.backend,
        "backend_kind": inner.backend.kind,
        "daemon": {
            "status": status,
            "pid": std::process::id(),
            "instance_id": inner.instance_id,
            "started_at_unix": inner.started_at_unix,
            "uptime_s": now.saturating_sub(inner.started_at_unix),
            "socket_ok": true,
        },
        "viewer": {
            "wanted": viewer_wanted,
            "connected": viewer_connected,
            "generation": viewer_generation,
            "connected_since": viewer_connected_since,
            "capture_ok": viewer_capture_ok,
            "dropped": viewer_reconnecting,
            "tainted": !session_taint.is_empty(),
            "stages": stage_views.iter().filter(|view| view["viewer"]["wanted"] == true).count(),
        },
        "session": {
            "present": session_present,
            "state": stage_state,
            "login_epoch": session_login_epoch,
            "tainted": session_taint,
        },
        "stages": stage_views,
        "started_at_unix": inner.started_at_unix,
        "uptime_s": now.saturating_sub(inner.started_at_unix),
        "socket_ok": true,
        "events_ok": event_ok,
        "journal_ok": journal_ok,
        "engine_ok": engine_ok,
        "last_event_seq": inner.events.last_seq(),
        "active_runs": active_runs,
        "host_lease_held": lease_held,
        "lease_status": if lease_ok { "ok" } else { "error" },
        "lease_stale": lease_stale,
        "lease": lease_inspection,
        "pending_recovery_ops": pending_recovery.len(),
        "pending_recovery": pending_recovery,
        "stale_locks": stale_locks.len(),
        "recovery": recovery,
        "checks": checks,
        "stale_after_ms": inner.config.limits.max_wait_ms.saturating_mul(2),
    });
    Ok(inner.success_envelope("daemon.health", request, None, result))
}

fn handle_metrics(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let active_runs = inner
        .runs
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .values()
        .filter(|handle| !handle.is_finished())
        .count();
    let result = json!({
        "schema_version": 1,
        "daemon": {
            "started_at_unix": inner.started_at_unix,
            "uptime_s": inner.now().saturating_sub(inner.started_at_unix),
            "connections": inner.connections.load(Ordering::SeqCst),
            "subscriptions": inner.subscriptions.load(Ordering::SeqCst),
            "active_runs": active_runs,
            "last_event_seq": inner.events.last_seq(),
        },
        "runs": {
            "active": active_runs,
        },
    });
    Ok(inner.success_envelope("daemon.metrics", request, None, result))
}

fn handle_logs_tail(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let filter = EventFilter {
        category: None,
        stage: request
            .params
            .get("stage")
            .and_then(Value::as_str)
            .map(str::to_owned),
        run_id: request
            .params
            .get("run_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
    };
    let limit = request
        .params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(50)
        .max(1);
    let page = inner.events.read_after(
        None,
        &filter,
        Some(limit),
        inner.config.limits.max_page_size.max(1),
    )?;
    let lines: Vec<Value> = page
        .events
        .iter()
        .map(|event| {
            json!({
                "seq": event.seq,
                "ts_unix": event.ts_unix,
                "type": event.event_type,
                "category": event.category,
                "stage": event.stage,
                "run_id": event.run_id,
                "ok": event.ok,
                "code": event.code,
                "message": event.message,
            })
        })
        .collect();
    Ok(inner.success_envelope(
        "logs.tail",
        request,
        None,
        json!({
            "lines": lines,
            "next_seq": page.next_seq,
            "retained_from_seq": page.retained_from_seq,
        }),
    ))
}

fn handle_stages_list(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let engine = any_engine(inner)?;
    let runtimes = engine.lifecycle_stages()?;
    let stages: Vec<Value> = runtimes
        .iter()
        .map(|runtime| serde_json::to_value(runtime).unwrap_or(Value::Null))
        .collect();
    Ok(inner.success_envelope(
        "stages.list",
        request,
        None,
        json!({"schema_version": 1, "stages": stages}),
    ))
}

fn stage_known(inner: &DaemonInner, stage: &str) -> bool {
    let journal = Journal::new(inner.roots.journal_path());
    let known = journal.known_stages().unwrap_or_default();
    if known.iter().any(|item| item == stage) {
        return true;
    }
    journal
        .pending_operations()
        .unwrap_or_default()
        .iter()
        .any(|op| op.stage == stage)
}

fn handle_stages_show(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let stage = request
        .params
        .get("stage")
        .and_then(Value::as_str)
        .ok_or_else(|| request_error(ErrorCode::RequestInvalid, "stage is required"))?;
    if !stage_known(inner, stage) {
        return Err(request_error(
            ErrorCode::ConfigStageNotFound,
            format!("stage '{stage}' is not registered"),
        ));
    }
    let engine = any_engine(inner)?;
    let runtime = engine.lifecycle_status(stage)?;
    let value = serde_json::to_value(&runtime).unwrap_or(Value::Null);
    Ok(inner.success_envelope("stages.show", request, None, value))
}

fn handle_leases_status(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let holder = HostLease::new(inner.roots.host_lease_path()).status(inner.now())?;
    Ok(inner.success_envelope(
        "leases.status",
        request,
        None,
        json!({
            "schema_version": 1,
            "held": holder.is_some(),
            "holder": holder,
        }),
    ))
}

fn handle_stages_up(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    scope: Option<&IdempotencyScope>,
    params_hash: &str,
) -> Result<ErrorEnvelope, StageError> {
    let stage = match request.params.get("stage").and_then(Value::as_str) {
        Some(stage) => stage.to_owned(),
        None => load_manifest(inner, &request.params)?.manifest.name.clone(),
    };
    let mode_text = request
        .params
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(|| request_error(ErrorCode::RequestInvalid, "mode is required"))?;
    let mode = parse_mode(mode_text)?;
    let owner = request.owner.clone().unwrap_or_default();
    let op_id = next_op_id(inner, "up");
    let params_hash = params_hash.to_owned();
    emit_stage_event(
        inner,
        request,
        "stage.requested",
        &stage,
        Some(mode.as_str()),
        true,
        format!("stage {stage} requested up in mode {mode}"),
        json!({"operation": "stages.up", "mode": mode, "owner": owner}),
        None,
    )?;
    let engine = inner.engine_for(mode)?;
    let outcome = match engine.lifecycle_up(&LifecycleRequest {
        op_id,
        stage: stage.clone(),
        mode,
        owner,
        idempotency_scope: scope.cloned(),
        params_hash,
        lease_ttl_secs: inner.config.lease_ttl_secs,
    }) {
        Ok(outcome) => outcome,
        Err(error) => {
            emit_stage_event(
                inner,
                request,
                "stage.transition_failed",
                &stage,
                Some(mode.as_str()),
                false,
                format!("stage {stage} up failed: {}", error.message),
                json!({"operation": "stages.up", "mode": mode, "code": error.code}),
                Some(&error),
            )?;
            return Err(error);
        }
    };
    let value = serde_json::to_value(&outcome).unwrap_or(Value::Null);
    emit_stage_event(
        inner,
        request,
        "stage.transitioned",
        &stage,
        Some(mode.as_str()),
        true,
        format!("stage {stage} up completed in state {}", outcome.state),
        json!({
            "operation": "stages.up",
            "from": "starting",
            "to": outcome.state,
            "mode": mode,
            "idempotent": outcome.idempotent,
        }),
        None,
    )?;
    Ok(inner.success_envelope("stages.up", request, None, value))
}

fn handle_stages_down(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    reset: bool,
    scope: Option<&IdempotencyScope>,
    params_hash: &str,
) -> Result<ErrorEnvelope, StageError> {
    if request
        .params
        .get("force")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let mut error = request_error(
            ErrorCode::PolicyApprovalRequired,
            "force teardown requires local human approval and is refused to agents",
        );
        error.details = json!({
            "operation": if reset { "stages.reset" } else { "stages.down" },
            "force": true,
            "human_required": true,
        });
        return Err(error);
    }
    let stage = match request.params.get("stage").and_then(Value::as_str) {
        Some(stage) => stage.to_owned(),
        None => load_manifest(inner, &request.params)?.manifest.name.clone(),
    };
    if !stage_known(inner, &stage) {
        return Err(request_error(
            ErrorCode::ConfigStageNotFound,
            format!("stage '{stage}' is not registered"),
        ));
    }
    let (mode, engine) = engine_for_runtime(inner, &stage)?;
    let owner = request.owner.clone().unwrap_or_default();
    let op_id = next_op_id(inner, if reset { "reset" } else { "down" });
    let params_hash = params_hash.to_owned();
    let engine_scope = if reset { None } else { scope.cloned() };
    let operation = if reset { "stages.reset" } else { "stages.down" };
    emit_stage_event(
        inner,
        request,
        "stage.requested",
        &stage,
        Some(mode.as_str()),
        true,
        format!("stage {stage} requested {operation}"),
        json!({"operation": operation, "mode": mode, "owner": owner}),
        None,
    )?;
    let down = engine.lifecycle_down(&LifecycleRequest {
        op_id: op_id.clone(),
        stage: stage.clone(),
        mode,
        owner: owner.clone(),
        idempotency_scope: engine_scope,
        params_hash: params_hash.clone(),
        lease_ttl_secs: inner.config.lease_ttl_secs,
    });
    let down = match down {
        Ok(outcome) => outcome,
        Err(error) => {
            emit_stage_event(
                inner,
                request,
                "stage.transition_failed",
                &stage,
                Some(mode.as_str()),
                false,
                format!("stage {stage} {operation} failed: {}", error.message),
                json!({"operation": operation, "mode": mode, "code": error.code}),
                Some(&error),
            )?;
            return Err(error);
        }
    };
    emit_stage_event(
        inner,
        request,
        "stage.transitioned",
        &stage,
        Some(mode.as_str()),
        true,
        format!("stage {stage} down completed in state {}", down.state),
        json!({
            "operation": "stages.down",
            "from": "stopping",
            "to": down.state,
            "mode": mode,
            "idempotent": down.idempotent,
        }),
        None,
    )?;
    if !reset {
        let value = serde_json::to_value(&down).unwrap_or(Value::Null);
        return Ok(inner.success_envelope("stages.down", request, None, value));
    }
    let up = match engine.lifecycle_up(&LifecycleRequest {
        op_id: next_op_id(inner, "resetup"),
        stage: stage.clone(),
        mode,
        owner,
        idempotency_scope: None,
        params_hash,
        lease_ttl_secs: inner.config.lease_ttl_secs,
    }) {
        Ok(outcome) => outcome,
        Err(error) => {
            emit_stage_event(
                inner,
                request,
                "stage.transition_failed",
                &stage,
                Some(mode.as_str()),
                false,
                format!("stage {stage} reset up failed: {}", error.message),
                json!({"operation": "stages.reset", "mode": mode, "code": error.code}),
                Some(&error),
            )?;
            return Err(error);
        }
    };
    emit_stage_event(
        inner,
        request,
        "stage.transitioned",
        &stage,
        Some(mode.as_str()),
        true,
        format!("stage {stage} reset up completed in state {}", up.state),
        json!({
            "operation": "stages.reset",
            "from": "down",
            "to": up.state,
            "mode": mode,
            "idempotent": up.idempotent,
        }),
        None,
    )?;
    let value = serde_json::to_value(&up).unwrap_or(Value::Null);
    Ok(inner.success_envelope("stages.reset", request, None, value))
}

fn parse_selection(params: &Value) -> Result<Vec<String>, StageError> {
    let mut selection = Vec::new();
    if let Some(test) = params.get("test").and_then(Value::as_str) {
        if !test.trim().is_empty() {
            selection.push(test.to_owned());
        }
    }
    if let Some(tests) = params.get("tests").and_then(Value::as_array) {
        for item in tests {
            let Some(name) = item.as_str() else {
                return Err(request_error(
                    ErrorCode::RequestInvalid,
                    "tests entries must be strings",
                ));
            };
            if !name.trim().is_empty() && !selection.iter().any(|item| item == name) {
                selection.push(name.to_owned());
            }
        }
    }
    Ok(selection)
}

fn request_wait_timeout(inner: &DaemonInner, params: &Value, key: &str) -> u64 {
    params
        .get(key)
        .and_then(Value::as_u64)
        .unwrap_or(inner.config.limits.max_wait_ms)
        .min(inner.config.limits.max_wait_ms)
}

fn resolve_run_timeout(inner: &DaemonInner, params: &Value) -> Result<Option<u64>, StageError> {
    match params.get("timeout_ms").and_then(Value::as_u64) {
        Some(timeout) if timeout > 0 => {
            if timeout > inner.config.limits.max_run_timeout_ms {
                return Err(request_error(
                    ErrorCode::ConfigTimeoutOutOfRange,
                    format!(
                        "timeout_ms {timeout} exceeds max_run_timeout_ms {}",
                        inner.config.limits.max_run_timeout_ms
                    ),
                ));
            }
            Ok(Some(timeout))
        }
        Some(_) => Err(request_error(
            ErrorCode::ConfigTimeoutOutOfRange,
            "timeout_ms must be greater than zero",
        )),
        None => Ok(None),
    }
}

type RunExecutor = Box<dyn FnOnce(&Arc<RunHandle>) -> Result<FinishedRun, StageError> + Send>;

#[expect(
    clippy::too_many_arguments,
    reason = "single-run admission carries request, run identity, selection, executor and wait policy"
)]
fn spawn_single_run(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    operation: &str,
    stage: String,
    mode: ModeId,
    timeout_ms: Option<u64>,
    wait: bool,
    selection: Vec<String>,
    execute: RunExecutor,
    deadline_override: Option<u64>,
) -> Result<ErrorEnvelope, StageError> {
    let owner = request.owner.clone().unwrap_or_default();
    let run_id = next_run_id(inner, &format!("{operation}-{}", stage));
    let now_ms = inner.clock.now_unix_ms();
    let deadline_ms = deadline_override.or_else(|| timeout_ms.map(|ms| now_ms.saturating_add(ms)));
    let meta = run_meta_for(RunMetaInput {
        run_id: &run_id,
        operation,
        stage: &stage,
        mode: Some(mode),
        modes: vec![mode],
        owner: &owner,
        started_at_unix: inner.now(),
        timeout_ms,
        selection: selection.clone(),
    });
    let handle = Arc::new(RunHandle::new(meta, deadline_ms, inner.clock.clone()));
    let pre_event = emit_run_event(
        inner,
        request,
        "run.started",
        &stage,
        Some(mode.as_str()),
        &run_id,
        true,
        format!("{operation} started on stage {stage} in mode {mode}"),
        json!({
            "operation": operation,
            "mode": mode,
            "stage": stage,
            "owner": owner,
            "selection": selection,
            "detached": !wait,
        }),
        None,
    )?;
    handle.set_event_seq(pre_event.seq);
    remember_run(inner, handle.clone());
    let worker_inner = inner.clone();
    let worker_request = request.clone();
    let worker_handle = handle.clone();
    let worker_operation = operation.to_owned();
    let worker_mode = mode;
    let worker_run_id = run_id.clone();
    let spawn = std::thread::Builder::new()
        .name(format!("staged-run-{run_id}"))
        .spawn(move || {
            let result = execute(&worker_handle);
            let finished = match result {
                Ok(finished) => finished,
                Err(error) => finished_from_error(
                    &worker_run_id,
                    &worker_operation,
                    &worker_handle.meta.stage,
                    Some(worker_mode.to_string()),
                    error,
                ),
            };
            finish_run(
                &worker_inner,
                &worker_request,
                &worker_handle,
                finished,
                &worker_operation,
            );
        });
    if let Err(error) = spawn {
        let failure = StageError::new(
            ErrorCode::HarnessInternalError,
            Phase::Report,
            format!("spawn run worker for {run_id}: {error}"),
        );
        let finished = finished_from_error(
            &run_id,
            operation,
            &stage,
            Some(mode.to_string()),
            failure.clone(),
        );
        finish_run(inner, request, &handle, finished, operation);
        return Err(failure);
    }
    if wait {
        let timeout = inner.config.limits.max_wait_ms;
        if let Some(finished) = handle.wait_timeout(timeout) {
            let mut envelope = finished.envelope;
            envelope.operation = operation.to_owned();
            envelope.run_id = run_id;
            return Ok(envelope);
        }
    }
    Ok(inner.success_envelope(
        operation,
        request,
        Some(run_id.clone()),
        json!({
            "run_id": run_id,
            "state": "running",
            "event_seq": handle.event_seq.load(Ordering::SeqCst),
            "operation": operation,
            "mode": mode,
            "stage": stage,
        }),
    ))
}

fn finish_run(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    handle: &Arc<RunHandle>,
    mut finished: FinishedRun,
    operation: &str,
) {
    let stage = handle.meta.stage.clone();
    let mode = handle.meta.mode.clone();
    let run_id = handle.meta.run_id.clone();
    let event_type = if finished.status == "cleanup_failed" {
        "run.cleanup_failed"
    } else {
        "run.finalized"
    };
    let event_result = emit_run_event(
        inner,
        request,
        event_type,
        &stage,
        mode.as_deref(),
        &run_id,
        finished.envelope.ok,
        format!("{operation} finished with status {}", finished.status),
        json!({
            "operation": operation,
            "status": finished.status,
            "result": finished.result,
            "rc": finished.rc,
            "cleanup_status": finished.cleanup_status,
            "cleanup_verified": finished.cleanup_verified,
            "bundle_id": finished.bundle_id,
            "matrix": finished.matrix.is_some(),
        }),
        finished.envelope.primary_error(),
    );
    if let Err(error) = event_result {
        finished.envelope = inner.failure_envelope(
            operation,
            request,
            Some(run_id.clone()),
            vec![error],
            None,
            None,
            finished.envelope.result.clone(),
        );
        finished.status = String::from("failed");
    }
    if operation == "tests.run" && finished.matrix.is_none() {
        let capabilities = extract_bundle_capabilities(&finished.bundle_id, inner);
        if capabilities.is_object() {
            if let Some(result) = finished
                .envelope
                .result
                .as_mut()
                .and_then(Value::as_object_mut)
            {
                result.insert(String::from("capability_results"), capabilities.clone());
                result.insert(String::from("capabilities"), capabilities);
            }
        }
    }
    finished.envelope.operation = operation.to_owned();
    finished.envelope.run_id = run_id;
    handle.finish(finished);
    stage_core::error::best_effort(
        refresh_pending_recovery(inner, None),
        "daemon.finish_run_refresh_pending_recovery",
    );
}

fn handle_tests_run(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    scope: Option<&IdempotencyScope>,
) -> Result<ErrorEnvelope, StageError> {
    let loaded = load_manifest(inner, &request.params)?;
    let requested_modes = requested_modes_from_params(&request.params)?;
    let outcome = build_plan_for(&loaded, &request.params, requested_modes.clone())?;
    let plan = outcome.plan;
    if !outcome.errors.is_empty() {
        let plan_value = serde_json::to_value(&plan).unwrap_or(Value::Null);
        return Ok(inner.failure_envelope(
            "tests.run",
            request,
            None,
            outcome.errors,
            None,
            None,
            Some(plan_value),
        ));
    }
    let modes = match requested_modes {
        Some(modes) => modes,
        None => {
            if plan.requested.modes.len() == 1 {
                plan.requested.modes.clone()
            } else {
                let mut error = request_error(
                    ErrorCode::ConfigModeAmbiguous,
                    "plan requested multiple modes; pass mode or modes explicitly",
                );
                error.details = json!({
                    "requested_modes": plan.requested.modes.iter().map(|m| m.to_string()).collect::<Vec<_>>()
                });
                return Err(error);
            }
        }
    };
    for mode in &modes {
        if !plan.requested.modes.contains(mode) {
            return Err(request_error(
                ErrorCode::ConfigOptionConflict,
                format!("plan does not include requested mode '{mode}'"),
            ));
        }
    }
    let selection = parse_selection(&request.params)?;
    let timeout_ms = resolve_run_timeout(inner, &request.params)?;
    let wait = request
        .params
        .get("wait")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let stage = loaded.manifest.name.clone();
    let owner = request.owner.clone().unwrap_or_default();
    let profile = plan.requested.profile.clone();
    if modes.len() == 1 {
        let mode = modes[0];
        let engine = inner.engine_for(mode)?;
        let worker_loaded = loaded.clone();
        let worker_plan = plan.clone();
        let worker_selection = selection.clone();
        let worker_correlation = request
            .correlation_id
            .clone()
            .or_else(|| request.request_id.clone());
        let worker_scope = scope.cloned();
        let worker_stage = stage.clone();
        let worker_owner = owner.clone();
        let worker_inner = inner.clone();
        if let Some(scope) = scope {
            let probe = TestRunRequest {
                run_id: String::new(),
                stage: stage.clone(),
                mode,
                owner: owner.clone(),
                correlation_id: worker_correlation.clone(),
                idempotency_scope: Some(scope.clone()),
                loaded: loaded.clone(),
                plan: plan.clone(),
                profile: profile.clone(),
                selection: selection.clone(),
                lockfile_sha256: plan.lock.sha256.clone(),
                lease_ttl_secs: inner.config.lease_ttl_secs,
                cancel: None,
            };
            match engine.lookup_test_idempotency(&probe)? {
                stage_engine::engine::TestIdempotencyLookup::NotRecorded => {}
                stage_engine::engine::TestIdempotencyLookup::Committed(outcome) => {
                    let outcome = *outcome;
                    let mut envelope = outcome.envelope;
                    envelope.operation = String::from("tests.run");
                    envelope.run_id = outcome.run_id;
                    envelope.replayed = Some(true);
                    return Ok(envelope);
                }
                stage_engine::engine::TestIdempotencyLookup::Failed { run_id, error } => {
                    let run_id = (!run_id.is_empty()).then_some(run_id);
                    let mut envelope = inner.failure_envelope(
                        "tests.run",
                        request,
                        run_id,
                        vec![*error],
                        None,
                        None,
                        None,
                    );
                    envelope.replayed = Some(true);
                    return Ok(envelope);
                }
                stage_engine::engine::TestIdempotencyLookup::Pending { run_id, op_id } => {
                    if let Some(handle) = find_handle(inner, &run_id) {
                        if let Some(finished) = handle.snapshot() {
                            let mut envelope = finished.envelope;
                            envelope.operation = String::from("tests.run");
                            envelope.run_id = run_id;
                            envelope.replayed = Some(true);
                            return Ok(envelope);
                        }
                        let mut envelope = inner.success_envelope(
                            "tests.run",
                            request,
                            Some(run_id.clone()),
                            json!({
                                "run_id": run_id,
                                "state": "running",
                                "event_seq": handle.event_seq.load(Ordering::SeqCst),
                                "operation": "tests.run",
                                "mode": mode,
                                "stage": stage,
                            }),
                        );
                        envelope.replayed = Some(true);
                        return Ok(envelope);
                    }
                    let mut error = StageError::new(
                        ErrorCode::DaemonStateStale,
                        Phase::Preflight,
                        format!(
                            "operation '{op_id}' is incomplete and recoverable; run recovery before replaying idempotency key '{}'",
                            scope.key
                        ),
                    );
                    error.details = json!({
                        "key": scope.key,
                        "operation": "tests.run",
                        "op_id": op_id,
                        "status": "failed",
                        "recoverable": false,
                        "incomplete": true,
                    });
                    let mut envelope = inner.failure_envelope(
                        "tests.run",
                        request,
                        (!run_id.is_empty()).then_some(run_id),
                        vec![error],
                        None,
                        None,
                        None,
                    );
                    envelope.replayed = Some(true);
                    return Ok(envelope);
                }
            }
        }
        return spawn_single_run(
            inner,
            request,
            "tests.run",
            stage,
            mode,
            timeout_ms,
            wait,
            selection,
            Box::new(move |handle| {
                let cancel_handle = handle.clone();
                let cancel = Arc::new(move || cancel_handle.should_cancel());
                let test_request = TestRunRequest {
                    run_id: handle.meta.run_id.clone(),
                    stage: worker_stage.clone(),
                    mode,
                    owner: worker_owner.clone(),
                    correlation_id: worker_correlation.clone(),
                    idempotency_scope: worker_scope.clone(),
                    loaded: worker_loaded.clone(),
                    plan: worker_plan.clone(),
                    profile: profile.clone(),
                    selection: worker_selection.clone(),
                    lockfile_sha256: worker_plan.lock.sha256.clone(),
                    lease_ttl_secs: worker_inner.config.lease_ttl_secs,
                    cancel: Some(cancel),
                };
                let result = engine.run_test(&test_request);
                match result {
                    Ok(outcome) => Ok(finished_from_outcome(
                        outcome,
                        "tests.run",
                        handle.timed_out.load(Ordering::SeqCst)
                            && !handle.cancel.load(Ordering::SeqCst),
                    )),
                    Err(error) => Err(error),
                }
            }),
            None,
        );
    }
    spawn_matrix_run(
        inner, request, loaded, plan, modes, selection, timeout_ms, wait, stage, owner, profile,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "matrix-run admission carries stagefile plan, modes, selection, owner and wait policy"
)]
fn spawn_matrix_run(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    loaded: LoadedStagefile,
    plan: stage_core::stagefile::Plan,
    modes: Vec<ModeId>,
    selection: Vec<String>,
    timeout_ms: Option<u64>,
    wait: bool,
    stage: String,
    owner: String,
    profile: String,
) -> Result<ErrorEnvelope, StageError> {
    let parent_id = next_run_id(inner, &format!("tests.run-matrix-{stage}"));
    let children: Vec<(ModeId, String)> = modes
        .iter()
        .map(|mode| (*mode, next_run_id(inner, &format!("matrix-{mode}"))))
        .collect();
    let now_ms = inner.clock.now_unix_ms();
    let deadline_ms = timeout_ms.map(|ms| now_ms.saturating_add(ms));
    let meta = run_meta_for(RunMetaInput {
        run_id: &parent_id,
        operation: "tests.run",
        stage: &stage,
        mode: None,
        modes: modes.clone(),
        owner: &owner,
        started_at_unix: inner.now(),
        timeout_ms,
        selection: selection.clone(),
    });
    let handle = Arc::new(RunHandle::new(
        meta.clone(),
        deadline_ms,
        inner.clock.clone(),
    ));
    let pre_event = emit_run_event(
        inner,
        request,
        "run.started",
        &stage,
        None,
        &parent_id,
        true,
        format!(
            "matrix tests.run started on stage {stage} for {} mode(s)",
            modes.len()
        ),
        json!({
            "operation": "tests.run",
            "matrix": true,
            "modes": modes.iter().map(|m| m.to_string()).collect::<Vec<_>>(),
            "children": children.iter().map(|(m, id)| json!({"mode": m, "run_id": id})).collect::<Vec<_>>(),
            "owner": owner,
            "selection": selection,
            "detached": !wait,
        }),
        None,
    )?;
    handle.set_event_seq(pre_event.seq);
    remember_run(inner, handle.clone());
    {
        let mut aliases = inner
            .run_aliases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (_, child_id) in &children {
            aliases.insert(child_id.clone(), handle.clone());
        }
    }
    prune_run_state(inner);
    let worker_inner = inner.clone();
    let worker_request = request.clone();
    let worker_handle = handle.clone();
    let worker_parent_id = parent_id.clone();
    let worker_children = children.clone();
    let worker_modes = modes.clone();
    let worker_stage = stage.clone();
    let worker_owner = owner.clone();
    let worker_profile = profile;
    let worker_correlation = request
        .correlation_id
        .clone()
        .or_else(|| request.request_id.clone());
    let spawn = std::thread::Builder::new()
        .name(format!("staged-matrix-{parent_id}"))
        .spawn(move || {
            let mut summaries = Vec::new();
            let mut errors = Vec::new();
            let mut any_cleanup_failed = false;
            for (mode, child_id) in &worker_children {
                if worker_handle.should_cancel() {
                    let cancelled = finished_from_error(
                        child_id,
                        "tests.run",
                        &worker_stage,
                        Some(mode.to_string()),
                        StageError::new(
                            ErrorCode::CancelRequested,
                            Phase::Execute,
                            "matrix run cancelled before mode started",
                        ),
                    );
                    summaries.push(matrix_summary(
                        child_id,
                        *mode,
                        &cancelled,
                        None,
                        None,
                        &worker_inner.backend,
                    ));
                    errors.extend(cancelled.envelope.errors.clone());
                    continue;
                }
                let child_event = emit_run_event(
                    &worker_inner,
                    &worker_request,
                    "run.started",
                    &worker_stage,
                    Some(mode.as_str()),
                    child_id,
                    true,
                    format!("matrix child run started for mode {mode}"),
                    json!({"operation": "tests.run", "mode": mode, "parent_run_id": worker_parent_id}),
                    None,
                );
                if let Err(error) = child_event {
                    errors.push(error.clone());
                    let failed = finished_from_error(
                        child_id,
                        "tests.run",
                        &worker_stage,
                        Some(mode.to_string()),
                        error,
                    );
                    summaries.push(matrix_summary(
                        child_id,
                        *mode,
                        &failed,
                        None,
                        None,
                        &worker_inner.backend,
                    ));
                    continue;
                }
                let cancelled_handle = worker_handle.clone();
                let cancel = Arc::new(move || cancelled_handle.should_cancel());
                let test_request = TestRunRequest {
                    run_id: child_id.clone(),
                    stage: worker_stage.clone(),
                    mode: *mode,
                    owner: worker_owner.clone(),
                    correlation_id: worker_correlation.clone(),
                    idempotency_scope: None,
                    loaded: loaded.clone(),
                    plan: plan.clone(),
                    profile: worker_profile.clone(),
                    selection: selection.clone(),
                    lockfile_sha256: plan.lock.sha256.clone(),
                    lease_ttl_secs: worker_inner.config.lease_ttl_secs,
                    cancel: Some(cancel),
                };
                let finished = match worker_inner.engine_for(*mode) {
                    Ok(engine) => match engine.run_test(&test_request) {
                        Ok(outcome) => {
                            let timed_out = worker_handle.timed_out.load(Ordering::SeqCst)
                                && !worker_handle.cancel.load(Ordering::SeqCst);
                            finished_from_outcome(outcome, "tests.run", timed_out)
                        }
                        Err(error) => finished_from_error(
                            child_id,
                            "tests.run",
                            &worker_stage,
                            Some(mode.to_string()),
                            error,
                        ),
                    },
                    Err(error) => finished_from_error(
                        child_id,
                        "tests.run",
                        &worker_stage,
                        Some(mode.to_string()),
                        error,
                    ),
                };
                if finished.cleanup_status.as_deref() == Some("failed") {
                    any_cleanup_failed = true;
                }
                let capabilities = extract_bundle_capabilities(&finished.bundle_id, &worker_inner);
                if let Err(error) = emit_run_event(
                    &worker_inner,
                    &worker_request,
                    "run.finalized",
                    &worker_stage,
                    Some(mode.as_str()),
                    child_id,
                    finished.envelope.ok,
                    format!("matrix child run for mode {mode} ended with {}", finished.status),
                    json!({
                        "operation": "tests.run",
                        "mode": mode,
                        "parent_run_id": worker_parent_id,
                        "status": finished.status,
                        "result": finished.result,
                        "rc": finished.rc,
                        "cleanup_status": finished.cleanup_status,
                        "cleanup_verified": finished.cleanup_verified,
                        "bundle_id": finished.bundle_id,
                    }),
                    finished.envelope.primary_error(),
                ) {
                    errors.push(error);
                }
                if !finished.envelope.ok {
                    errors.extend(finished.envelope.errors.clone());
                }
                summaries.push(matrix_summary(
                    child_id,
                    *mode,
                    &finished,
                    None,
                    Some(capabilities),
                    &worker_inner.backend,
                ));
            }
            let aggregate_result = json!({
                "run_id": worker_parent_id,
                "matrix": true,
                "stage": worker_stage,
                "modes": worker_modes.iter().map(|m| m.to_string()).collect::<Vec<_>>(),
                "runs": summaries,
            });
            let cleanup = if any_cleanup_failed {
                CleanupReport::failed(Vec::new(), ResidualState::default())
            } else {
                CleanupReport::not_required()
            };
            let mut ctx = RunContext::new(&worker_parent_id, "tests.run");
            ctx.correlation_id = worker_correlation.clone();
            let envelope = if errors.is_empty() {
                ErrorEnvelope::success(ctx, aggregate_result.clone(), cleanup)
            } else if any_cleanup_failed {
                ErrorEnvelope::failure_with(
                    ctx,
                    errors,
                    cleanup,
                    PartialState::present(
                        "matrix cleanup did not verify residual state for all modes",
                        vec![String::from("stage.up"), String::from("stage.test")],
                    ),
                    Vec::new(),
                    stage_core::error::EvidenceRef::default(),
                    Some(aggregate_result.clone()),
                )
            } else {
                ErrorEnvelope::failure_with(
                    ctx,
                    errors,
                    cleanup,
                    PartialState::none(),
                    Vec::new(),
                    stage_core::error::EvidenceRef::default(),
                    Some(aggregate_result.clone()),
                )
            };
            let ok = envelope.ok;
            let rc = i32::from(envelope.exit_code());
            let finished = FinishedRun {
                envelope,
                status: if worker_handle.timed_out.load(Ordering::SeqCst)
                    && !worker_handle.cancel.load(Ordering::SeqCst)
                {
                    String::from("timeout")
                } else if ok {
                    String::from("completed")
                } else {
                    String::from("failed")
                },
                result: Some(if ok {
                    String::from("pass")
                } else {
                    String::from("error")
                }),
                rc: Some(rc),
                cleanup_status: None,
                cleanup_verified: None,
                bundle_id: None,
                matrix: Some(aggregate_result),
            };
            finish_run(
                &worker_inner,
                &worker_request,
                &worker_handle,
                finished,
                "tests.run",
            );
        });
    if let Err(error) = spawn {
        let failure = StageError::new(
            ErrorCode::HarnessInternalError,
            Phase::Report,
            format!("spawn matrix run worker for {parent_id}: {error}"),
        );
        let finished = finished_from_error(&parent_id, "tests.run", &stage, None, failure.clone());
        finish_run(inner, request, &handle, finished, "tests.run");
        return Err(failure);
    }
    if wait {
        let timeout = inner.config.limits.max_wait_ms;
        if let Some(finished) = handle.wait_timeout(timeout) {
            let mut envelope = finished.envelope;
            envelope.operation = String::from("tests.run");
            envelope.run_id = parent_id;
            return Ok(envelope);
        }
    }
    let children_list: Vec<Value> = children
        .iter()
        .map(|(mode, run_id)| json!({"mode": mode, "run_id": run_id}))
        .collect();
    Ok(inner.success_envelope(
        "tests.run",
        request,
        Some(parent_id.clone()),
        json!({
            "run_id": parent_id,
            "state": "running",
            "event_seq": handle.event_seq.load(Ordering::SeqCst),
            "operation": "tests.run",
            "matrix": true,
            "modes": modes.iter().map(|m| m.to_string()).collect::<Vec<_>>(),
            "runs": children_list,
        }),
    ))
}

fn extract_bundle_capabilities(bundle_id: &Option<String>, inner: &DaemonInner) -> Value {
    let Some(run_id) = bundle_id else {
        return Value::Null;
    };
    let Ok(bundles) = stage_core::evidence_v2::list_bundles(&inner.roots.evidence_root) else {
        return Value::Null;
    };
    let Some(summary) = bundles.into_iter().find(|item| &item.run_id == run_id) else {
        return Value::Null;
    };
    let Ok(text) = fs::read_to_string(summary.path.join("fingerprint.json")) else {
        return Value::Null;
    };
    let Ok(value) = serde_json::from_str::<Value>(&text) else {
        return Value::Null;
    };
    value
        .get("mode_metadata")
        .and_then(|item| item.get("capabilities"))
        .cloned()
        .unwrap_or(Value::Null)
}

fn matrix_summary(
    run_id: &str,
    mode: ModeId,
    finished: &FinishedRun,
    primary_capabilities: Option<Value>,
    extra_capabilities: Option<Value>,
    backend: &stage_core::evidence_v2::BackendIdentity,
) -> Value {
    let capabilities = extra_capabilities
        .or(primary_capabilities)
        .unwrap_or(Value::Null);
    let mut envelope = finished.envelope.clone();
    stamp_envelope_backend(backend, &mut envelope);
    let envelope_value = api::envelope_json(&envelope);
    json!({
        "run_id": run_id,
        "mode": mode,
        "state": finished.status,
        "result": finished.result,
        "rc": finished.rc,
        "work_result": finished.result,
        "verdict": envelope_value.get("result").and_then(|r| r.get("result")).cloned().unwrap_or(Value::Null),
        "cleanup": finished.cleanup_status,
        "cleanup_verified": finished.cleanup_verified,
        "bundle_id": finished.bundle_id,
        "capability_results": capabilities,
        "capabilities": capabilities,
        "envelope": envelope_value,
    })
}

fn handle_runs_start(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    scope: Option<&IdempotencyScope>,
    params_hash: &str,
) -> Result<ErrorEnvelope, StageError> {
    let loaded = load_manifest(inner, &request.params)?;
    let outcome = build_plan_for(&loaded, &request.params, None)?;
    if !outcome.errors.is_empty() {
        return Ok(inner.failure_envelope(
            "runs.start",
            request,
            None,
            outcome.errors,
            None,
            None,
            Some(serde_json::to_value(&outcome.plan).unwrap_or(Value::Null)),
        ));
    }
    let plan = outcome.plan;
    let mode = plan
        .requested
        .modes
        .first()
        .copied()
        .ok_or_else(|| request_error(ErrorCode::ConfigModeAmbiguous, "mode is ambiguous"))?;
    let stage = loaded.manifest.name.clone();
    let selection = parse_selection(&request.params)?;
    let exec = match request.params.get("exec") {
        Some(value) => {
            let object = value.as_object().ok_or_else(|| {
                request_error(ErrorCode::RequestInvalid, "exec must be an object")
            })?;
            let argv = object
                .get("argv")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if argv.is_empty()
                || request.params.get("test").is_some()
                || request.params.get("tests").is_some()
            {
                return Err(request_error(
                    ErrorCode::ConfigOptionConflict,
                    "exec requires a non-empty argv and is mutually exclusive with test(s)",
                ));
            }
            let name = object
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("exec")
                .to_owned();
            Some(LowLevelExec { argv, name })
        }
        None => None,
    };
    let timeout_ms = resolve_run_timeout(inner, &request.params)?;
    let wait = request
        .params
        .get("wait")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let engine = inner.engine_for(mode)?;
    let owner = request.owner.clone().unwrap_or_default();
    let operation = "runs.start";
    let worker_loaded = loaded;
    let worker_plan = plan.clone();
    let worker_selection = selection.clone();
    let worker_stage = stage.clone();
    let worker_owner = owner.clone();
    let worker_exec = exec;
    let correlation = request
        .correlation_id
        .clone()
        .or_else(|| request.request_id.clone());
    let worker_scope = scope.cloned();
    let params_hash = params_hash.to_owned();
    let worker_max_timeout = inner.config.limits.max_run_timeout_ms;
    spawn_single_run(
        inner,
        request,
        operation,
        stage,
        mode,
        timeout_ms,
        wait,
        selection,
        Box::new(move |handle| {
            let cancel_handle = handle.clone();
            let cancel = Arc::new(move || cancel_handle.should_cancel());
            let op_id = format!("{}:runs.start", handle.meta.run_id);
            let request = LowLevelRunRequest {
                run_id: handle.meta.run_id.clone(),
                op_id,
                stage: worker_stage,
                mode,
                owner: worker_owner,
                correlation_id: correlation,
                idempotency_scope: worker_scope,
                params_hash,
                loaded: worker_loaded,
                plan: worker_plan,
                selection: worker_selection,
                exec: worker_exec,
                timeout_ms: timeout_ms.unwrap_or(worker_max_timeout),
                cancel: Some(cancel),
            };
            let outcome = engine.low_level_run(&request)?;
            low_level_finished(&handle.meta.run_id, &outcome)
        }),
        None,
    )
}

fn low_level_finished(
    run_id: &str,
    outcome: &LowLevelRunOutcome,
) -> Result<FinishedRun, StageError> {
    let value = serde_json::to_value(outcome).unwrap_or(Value::Null);
    let ctx = RunContext::new(run_id, "runs.start").with_mode(Some(outcome.mode.to_string()));
    let envelope = match outcome.result {
        RunResult::Pass => {
            ErrorEnvelope::success(ctx.clone(), value, CleanupReport::not_required())
        }
        RunResult::Fail => {
            let error = StageError::new(
                ErrorCode::TestAssertionFailed,
                Phase::Execute,
                format!("low-level run exited with rc {}", outcome.rc),
            );
            ErrorEnvelope::failure_with(
                ctx.clone(),
                vec![error],
                CleanupReport::not_required(),
                PartialState::none(),
                Vec::new(),
                stage_core::error::EvidenceRef::default(),
                Some(value),
            )
        }
        RunResult::Timeout => {
            let error = StageError::new(
                ErrorCode::TimeoutTest,
                Phase::Execute,
                "low-level run timed out",
            );
            ErrorEnvelope::failure_with(
                ctx.clone(),
                vec![error],
                CleanupReport::not_required(),
                PartialState::none(),
                Vec::new(),
                stage_core::error::EvidenceRef::default(),
                Some(value),
            )
        }
        RunResult::Cancelled => {
            let error = StageError::new(
                ErrorCode::CancelRequested,
                Phase::Execute,
                "low-level run cancelled",
            );
            ErrorEnvelope::failure_with(
                ctx.clone(),
                vec![error],
                CleanupReport::not_required(),
                PartialState::none(),
                Vec::new(),
                stage_core::error::EvidenceRef::default(),
                Some(value),
            )
        }
        other => {
            let error = StageError::new(
                ErrorCode::TestAdapterFailed,
                Phase::Execute,
                format!("low-level run ended with {}", other.as_str()),
            );
            ErrorEnvelope::failure_with(
                ctx.clone(),
                vec![error],
                CleanupReport::not_required(),
                PartialState::none(),
                Vec::new(),
                stage_core::error::EvidenceRef::default(),
                Some(value),
            )
        }
    };
    let ok = envelope.ok;
    Ok(FinishedRun {
        envelope,
        status: if ok {
            String::from("completed")
        } else {
            String::from("failed")
        },
        result: Some(outcome.result.as_str().to_owned()),
        rc: Some(outcome.rc),
        cleanup_status: Some(String::from("not_required")),
        cleanup_verified: Some(true),
        bundle_id: None,
        matrix: None,
    })
}

fn envelope_from_persisted_view(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    operation: &str,
    run_id: &str,
    view: &Value,
) -> Option<Value> {
    let envelope = view.get("envelope").cloned()?;
    if !envelope.is_object() {
        return None;
    }
    let mut value = envelope;
    if let Some(object) = value.as_object_mut() {
        object.insert(String::from("operation"), json!(operation));
        object.insert(String::from("run_id"), json!(run_id));
        object.insert(String::from("protocol_version"), json!(PROTOCOL_VERSION));
        if let Some(id) = &request.id {
            object.insert(String::from("id"), json!(id));
        }
        if !object.contains_key("backend") {
            object.insert(
                String::from("backend"),
                serde_json::to_value(&inner.backend).unwrap_or(Value::Null),
            );
        }
    }
    Some(value)
}

fn handle_runs_wait(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let run_id = request
        .params
        .get("run_id")
        .and_then(Value::as_str)
        .ok_or_else(|| request_error(ErrorCode::RequestInvalid, "run_id is required"))?;
    let timeout = request_wait_timeout(inner, &request.params, "timeout_ms");
    if let Some(handle) = find_handle(inner, run_id) {
        if let Some(finished) = handle.wait_timeout(timeout) {
            let mut envelope = finished.envelope;
            envelope.run_id = handle.meta.run_id.clone();
            envelope.operation = String::from("runs.wait");
            return Ok(envelope);
        }
        return Ok(inner.success_envelope(
            "runs.wait",
            request,
            Some(handle.meta.run_id.clone()),
            json!({
                "run_id": handle.meta.run_id,
                "state": "running",
                "event_seq": handle.event_seq.load(Ordering::SeqCst),
                "last_event_seq": inner.events.last_seq(),
                "next_seq": inner.events.last_seq(),
            }),
        ));
    }
    if let Some(view) = persisted_run_view(inner, run_id) {
        let state = view
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("completed");
        if state == "running" {
            return Ok(inner.success_envelope("runs.wait", request, Some(run_id.to_owned()), view));
        }
        let failed = view
            .get("envelope")
            .and_then(|item| item.get("ok"))
            .and_then(Value::as_bool)
            == Some(false);
        if failed {
            if let Some(mut value) =
                envelope_from_persisted_view(inner, request, "runs.wait", run_id, &view)
            {
                if let Some(object) = value.as_object_mut() {
                    object.insert(String::from("ok"), json!(false));
                }
                return match serde_json::from_value::<ErrorEnvelope>(value) {
                    Ok(envelope) => Ok(envelope),
                    Err(_) => Ok(inner.failure_envelope(
                        "runs.wait",
                        request,
                        Some(run_id.to_owned()),
                        vec![run_stale_error(run_id, &view)],
                        None,
                        None,
                        Some(view),
                    )),
                };
            }
            return Ok(inner.failure_envelope(
                "runs.wait",
                request,
                Some(run_id.to_owned()),
                vec![run_stale_error(run_id, &view)],
                None,
                None,
                Some(view),
            ));
        }
        return Ok(inner.success_envelope("runs.wait", request, Some(run_id.to_owned()), view));
    }
    Err(request_error(
        ErrorCode::ConfigRunNotFound,
        format!("run '{run_id}' was not found"),
    ))
}

fn run_stale_error(run_id: &str, view: &Value) -> StageError {
    let state = view
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let mut error = StageError::new(
        ErrorCode::DaemonStateStale,
        Phase::Report,
        format!(
            "reconciled run '{run_id}' ended in state '{state}' after daemon restart; inspect runs.show/events before retrying"
        ),
    );
    error.details = json!({
        "run_id": run_id,
        "state": state,
        "result": view.get("result"),
        "reconciled": true,
        "status": "failed",
        "recoverable": false,
    });
    error
}

fn handle_runs_cancel(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let run_id = request
        .params
        .get("run_id")
        .and_then(Value::as_str)
        .ok_or_else(|| request_error(ErrorCode::RequestInvalid, "run_id is required"))?;
    let owner = request.owner.clone().unwrap_or_default();
    let Some(handle) = find_handle(inner, run_id) else {
        if let Some(view) = persisted_run_view(inner, run_id) {
            let persisted_owner = view
                .get("owner")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if persisted_owner != owner {
                let mut error = request_error(
                    ErrorCode::PolicyLeaseOwnerMismatch,
                    format!("run '{run_id}' is owned by '{persisted_owner}', not '{owner}'"),
                );
                error.details = json!({
                    "run_id": run_id,
                    "holder": {"owner": persisted_owner},
                    "requested_owner": owner,
                });
                return Err(error);
            }
            let failed = view
                .get("envelope")
                .and_then(|item| item.get("ok"))
                .and_then(Value::as_bool)
                == Some(false);
            if failed {
                if let Some(value) =
                    envelope_from_persisted_view(inner, request, "runs.cancel", run_id, &view)
                {
                    if let Ok(envelope) = serde_json::from_value::<ErrorEnvelope>(value) {
                        return Ok(envelope);
                    }
                }
                return Ok(inner.failure_envelope(
                    "runs.cancel",
                    request,
                    Some(run_id.to_owned()),
                    vec![run_stale_error(run_id, &view)],
                    None,
                    None,
                    Some(view),
                ));
            }
            return Ok(inner.success_envelope(
                "runs.cancel",
                request,
                Some(run_id.to_owned()),
                json!({
                    "run_id": run_id,
                    "cancel_requested": false,
                    "already_finished": true,
                    "state": view.get("state").cloned().unwrap_or(json!("completed")),
                }),
            ));
        }
        return Err(request_error(
            ErrorCode::ConfigRunNotFound,
            format!("run '{run_id}' was not found"),
        ));
    };
    if handle.meta.owner != owner {
        let mut error = request_error(
            ErrorCode::PolicyLeaseOwnerMismatch,
            format!(
                "run '{run_id}' is owned by '{}', not '{owner}'",
                handle.meta.owner
            ),
        );
        error.details = json!({
            "run_id": run_id,
            "holder": {"owner": handle.meta.owner},
            "requested_owner": owner,
        });
        return Err(error);
    }
    if handle.is_finished() {
        if let Some(finished) = handle.snapshot() {
            let mut envelope = finished.envelope;
            envelope.operation = String::from("runs.cancel");
            return Ok(envelope);
        }
    }
    emit_run_event(
        inner,
        request,
        "run.cancel_requested",
        &handle.meta.stage,
        handle.meta.mode.as_deref(),
        &handle.meta.run_id,
        true,
        format!("cancel requested for run {}", handle.meta.run_id),
        json!({
            "run_id": handle.meta.run_id,
            "reason": request.params.get("reason").and_then(Value::as_str),
            "owner": owner,
        }),
        None,
    )?;
    handle.cancel.store(true, Ordering::SeqCst);
    let wait_timeout = inner.config.limits.max_wait_ms.min(10_000);
    if let Some(finished) = handle.wait_timeout(wait_timeout.max(1)) {
        let mut envelope = finished.envelope;
        envelope.run_id = handle.meta.run_id.clone();
        envelope.operation = String::from("runs.cancel");
        return Ok(envelope);
    }
    Ok(inner.success_envelope(
        "runs.cancel",
        request,
        Some(handle.meta.run_id.clone()),
        json!({
            "run_id": handle.meta.run_id,
            "state": "cancelling",
            "cancel_requested": true,
            "event_seq": handle.event_seq.load(Ordering::SeqCst),
        }),
    ))
}

fn handle_runs_list(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let mut views = all_run_views(inner);
    if let Some(stage) = request.params.get("stage").and_then(Value::as_str) {
        views.retain(|view| view.get("stage").and_then(Value::as_str) == Some(stage));
    }
    if let Some(mode) = request.params.get("mode").and_then(Value::as_str) {
        views.retain(|view| {
            view.get("mode").and_then(Value::as_str) == Some(mode)
                || view
                    .get("modes")
                    .and_then(Value::as_array)
                    .map(|items| items.iter().any(|item| item.as_str() == Some(mode)))
                    .unwrap_or(false)
        });
    }
    views.sort_by(|a, b| {
        let a_start = a
            .get("started_at_unix")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let b_start = b
            .get("started_at_unix")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let a_id = a.get("run_id").and_then(Value::as_str).unwrap_or("");
        let b_id = b.get("run_id").and_then(Value::as_str).unwrap_or("");
        b_start.cmp(&a_start).then_with(|| b_id.cmp(a_id))
    });
    if let Some(cursor) = request.params.get("cursor").and_then(Value::as_str) {
        let Some(index) = views
            .iter()
            .position(|view| view.get("run_id").and_then(Value::as_str) == Some(cursor))
        else {
            return Err(request_error(
                ErrorCode::RequestInvalid,
                format!("unknown runs cursor '{cursor}'"),
            ));
        };
        views.drain(..=index);
    }
    let limit = request
        .params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(inner.config.limits.max_page_size)
        .max(1)
        .min(inner.config.limits.max_page_size.max(1));
    let has_more = views.len() > limit;
    views.truncate(limit);
    let next_cursor = if has_more {
        views
            .last()
            .and_then(|view| view.get("run_id").and_then(Value::as_str))
            .map(str::to_owned)
    } else {
        None
    };
    Ok(inner.success_envelope(
        "runs.list",
        request,
        None,
        json!({
            "schema_version": 1,
            "runs": views,
            "next_cursor": next_cursor,
            "has_more": has_more,
        }),
    ))
}

fn handle_runs_show(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let run_id = request
        .params
        .get("run_id")
        .and_then(Value::as_str)
        .ok_or_else(|| request_error(ErrorCode::RequestInvalid, "run_id is required"))?;
    if let Some(handle) = find_handle(inner, run_id) {
        let view = if handle.meta.run_id == run_id {
            run_view_from_handle(&handle, &inner.backend)
        } else {
            alias_child_view(&handle, run_id)
        };
        return Ok(inner.success_envelope("runs.show", request, Some(run_id.to_owned()), view));
    }
    if let Some(view) = persisted_run_view(inner, run_id) {
        return Ok(inner.success_envelope("runs.show", request, Some(run_id.to_owned()), view));
    }
    Err(request_error(
        ErrorCode::ConfigRunNotFound,
        format!("run '{run_id}' was not found"),
    ))
}

fn alias_child_view(handle: &Arc<RunHandle>, child_id: &str) -> Value {
    if let Some(finished) = handle.snapshot() {
        if let Some(summary) = finished
            .matrix
            .as_ref()
            .and_then(|matrix| matrix.get("runs"))
            .and_then(Value::as_array)
            .and_then(|runs| {
                runs.iter()
                    .find(|item| item.get("run_id").and_then(Value::as_str) == Some(child_id))
            })
        {
            return json!({
                "run_id": child_id,
                "operation": "tests.run",
                "stage": handle.meta.stage,
                "mode": summary.get("mode").cloned().unwrap_or(Value::Null),
                "modes": summary.get("mode").cloned().map(|mode| json!([mode])).unwrap_or_else(|| json!([])),
                "owner": handle.meta.owner,
                "parent_run_id": handle.meta.run_id,
                "started_at_unix": handle.meta.started_at_unix,
                "state": summary.get("state").cloned().unwrap_or(json!("failed")),
                "result": summary.get("result").cloned().unwrap_or(Value::Null),
                "rc": summary.get("rc").cloned().unwrap_or(Value::Null),
                "cleanup": json!({
                    "status": summary.get("cleanup").cloned().unwrap_or(Value::Null),
                    "verified": summary.get("cleanup_verified").cloned().unwrap_or(Value::Null),
                }),
                "evidence": {
                    "bundle_id": summary.get("bundle_id").cloned().unwrap_or(Value::Null),
                    "redacted": true,
                },
                "capability_results": summary.get("capability_results").cloned().unwrap_or(Value::Null),
                "capabilities": summary.get("capabilities").cloned().unwrap_or(Value::Null),
                "envelope": summary.get("envelope").cloned().unwrap_or(Value::Null),
            });
        }
    }
    json!({
        "run_id": child_id,
        "operation": "tests.run",
        "stage": handle.meta.stage,
        "mode": Value::Null,
        "modes": handle.meta.modes,
        "owner": handle.meta.owner,
        "parent_run_id": handle.meta.run_id,
        "started_at_unix": handle.meta.started_at_unix,
        "state": "running",
    })
}

fn run_view_from_handle(
    handle: &Arc<RunHandle>,
    backend: &stage_core::evidence_v2::BackendIdentity,
) -> Value {
    let base = json!({
        "run_id": handle.meta.run_id,
        "operation": handle.meta.operation,
        "stage": handle.meta.stage,
        "mode": handle.meta.mode,
        "modes": handle.meta.modes,
        "owner": handle.meta.owner,
        "started_at_unix": handle.meta.started_at_unix,
        "timeout_ms": handle.meta.timeout_ms,
        "selection": handle.meta.selection,
        "event_seq": handle.event_seq.load(Ordering::SeqCst),
    });
    let mut view = base;
    if let Some(finished) = handle.snapshot() {
        if let Some(object) = view.as_object_mut() {
            object.insert(String::from("state"), json!(finished.status));
            object.insert(String::from("result"), json!(finished.result));
            object.insert(String::from("rc"), json!(finished.rc));
            object.insert(
                String::from("cleanup"),
                json!({"status": finished.cleanup_status, "verified": finished.cleanup_verified}),
            );
            object.insert(
                String::from("evidence"),
                json!({"bundle_id": finished.bundle_id, "redacted": true}),
            );
            if let Some(matrix) = &finished.matrix {
                object.insert(String::from("matrix"), matrix.clone());
                if let Some(runs) = matrix.get("runs") {
                    object.insert(String::from("runs"), runs.clone());
                }
            }
            let mut envelope = finished.envelope.clone();
            stamp_envelope_backend(backend, &mut envelope);
            object.insert(String::from("envelope"), api::envelope_json(&envelope));
        }
    } else if let Some(object) = view.as_object_mut() {
        object.insert(String::from("state"), json!("running"));
    }
    view
}

fn run_view_from_journal(
    record: &stage_engine::journal::JournalRunRecord,
    backend: &stage_core::evidence_v2::BackendIdentity,
) -> Value {
    let operation = if record.op_kind == "stage.test" {
        "tests.run"
    } else {
        record.op_kind.as_str()
    };
    let outcome = record.outcome.as_ref();
    let mut envelope_value = outcome
        .and_then(|value| value.get("envelope"))
        .cloned()
        .unwrap_or(Value::Null);
    let record_cleanup = match &record.cleanup {
        Some(verdict) if !verdict.verified_clean() => stage_core::error::CleanupReport::failed(
            Vec::new(),
            stage_core::error::ResidualState::default(),
        ),
        _ => stage_core::error::CleanupReport::not_required(),
    };
    if envelope_value.is_null() {
        if let Some(mut failure) = record.failure.clone() {
            failure.details = json!({
                "key": record.idempotency_scope.as_ref().map(|scope| scope.key.clone()),
                "op_id": record.op_id,
                "status": "failed",
                "recoverable": false,
            });
            let mut ctx = stage_core::error::RunContext::new(&record.run_id, operation)
                .with_mode(Some(record.mode.to_string()));
            ctx.operation = operation.to_owned();
            let envelope = ErrorEnvelope::failure(
                ctx,
                vec![failure],
                record_cleanup.clone(),
                stage_core::error::PartialState::none(),
            );
            envelope_value = api::envelope_json(&envelope);
        }
    }
    let parsed = serde_json::from_value::<ErrorEnvelope>(envelope_value.clone());
    let mut envelope = match parsed {
        Ok(envelope) => envelope,
        Err(parse_error) => {
            let mut ctx = stage_core::error::RunContext::new(&record.run_id, operation)
                .with_mode(Some(record.mode.to_string()));
            ctx.operation = operation.to_owned();
            let failure = stage_core::error::StageError::new(
                stage_core::error::ErrorCode::HarnessEvidenceIntegrityFailed,
                stage_core::error::Phase::Report,
                format!("persisted run outcome envelope is unreadable: {parse_error}"),
            );
            ErrorEnvelope::failure(
                ctx,
                vec![failure],
                record_cleanup,
                stage_core::error::PartialState::none(),
            )
        }
    };
    stamp_envelope_backend(backend, &mut envelope);
    envelope_value = api::envelope_json(&envelope);
    let result = outcome
        .and_then(|value| value.get("verdict"))
        .and_then(|verdict| verdict.get("result"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| record.failure.as_ref().map(|_| String::from("error")));
    let rc = outcome
        .and_then(|value| value.get("verdict"))
        .and_then(|verdict| verdict.get("rc"))
        .and_then(Value::as_i64);
    let cleanup = record.cleanup.as_ref().map(|verdict| {
        json!({
            "required": verdict.required,
            "verified": verdict.verified_clean(),
        })
    });
    let state = if !record.completed {
        "running"
    } else if record.failure.is_some()
        || envelope_value.get("ok").and_then(Value::as_bool) == Some(false)
    {
        "failed"
    } else {
        "completed"
    };
    json!({
        "run_id": record.run_id,
        "operation": operation,
        "stage": record.stage,
        "mode": record.mode,
        "owner": record.owner,
        "started_at_unix": record.created_at_unix,
        "updated_at_unix": record.updated_at_unix,
        "state": state,
        "result": result,
        "rc": rc,
        "cleanup": cleanup,
        "evidence": envelope_value.get("evidence").cloned().unwrap_or(json!({"bundle_id": record.run_id, "redacted": true})),
        "envelope": envelope_value,
    })
}

fn run_view_from_bundle(summary: &stage_core::evidence_v2::BundleSummary) -> Value {
    let started = fs::read_to_string(summary.path.join("run.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|value| {
            value
                .get("created_at")
                .and_then(Value::as_str)
                .and_then(stage_core::evidence_v2::parse_timestamp)
        })
        .unwrap_or(0);
    json!({
        "run_id": summary.run_id,
        "operation": "tests.run",
        "stage": Value::Null,
        "mode": summary.mode,
        "started_at_unix": started,
        "state": if summary.verified { "completed" } else { "incomplete" },
        "result": summary.result.map(|item| item.as_str()),
        "verified": summary.verified,
        "evidence": {"bundle_id": summary.run_id, "redacted": true},
    })
}

fn all_run_views(inner: &DaemonInner) -> Vec<Value> {
    let mut by_id: BTreeMap<String, Value> = BTreeMap::new();
    {
        let runs = inner
            .runs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (id, handle) in runs.iter() {
            by_id.insert(id.clone(), run_view_from_handle(handle, &inner.backend));
        }
    }
    let journal = Journal::new(inner.roots.journal_path());
    if let Ok(records) = journal.run_records() {
        for (run_id, record) in records {
            if record.op_kind == "stage.test" || record.op_kind == "runs.start" {
                by_id
                    .entry(run_id)
                    .or_insert_with(|| run_view_from_journal(&record, &inner.backend));
            }
        }
    }
    if let Ok(bundles) = stage_core::evidence_v2::list_bundles(&inner.roots.evidence_root) {
        for summary in bundles {
            by_id
                .entry(summary.run_id.clone())
                .or_insert_with(|| run_view_from_bundle(&summary));
        }
    }
    by_id.into_values().collect()
}

fn persisted_run_view(inner: &DaemonInner, run_id: &str) -> Option<Value> {
    all_run_views(inner)
        .into_iter()
        .find(|view| view.get("run_id").and_then(Value::as_str) == Some(run_id))
}

fn handle_shot(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let stage = match request.params.get("stage").and_then(Value::as_str) {
        Some(stage) => stage.to_owned(),
        None => {
            let run_id = request
                .params
                .get("run_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    request_error(ErrorCode::ConfigUsageInvalid, "stage or run_id is required")
                })?;
            find_handle(inner, run_id)
                .map(|handle| handle.meta.stage.clone())
                .or_else(|| {
                    persisted_run_view(inner, run_id).and_then(|view| {
                        view.get("stage").and_then(Value::as_str).map(str::to_owned)
                    })
                })
                .ok_or_else(|| {
                    request_error(
                        ErrorCode::ConfigRunNotFound,
                        format!("run '{run_id}' not found"),
                    )
                })?
        }
    };
    let selector = request
        .params
        .get("selector")
        .and_then(Value::as_str)
        .unwrap_or("screenshot")
        .to_owned();
    let (mode, engine) = engine_for_runtime(inner, &stage)?;
    emit_run_event(
        inner,
        request,
        "capture.requested",
        &stage,
        Some(mode.as_str()),
        &format!("capture-{}", inner.now()),
        true,
        format!("capture requested for stage {stage}"),
        json!({"operation": "shots.capture", "selector": selector, "mode": mode}),
        None,
    )?;
    let captured = engine.capture_viewer(&stage, &selector)?;
    let seq = inner.run_counter.fetch_add(1, Ordering::SeqCst);
    let capture_id = format!("capture-{}-{seq}", inner.now());
    let extension: String = captured
        .extension
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .collect::<String>();
    let extension = if extension.is_empty() {
        String::from("bin")
    } else {
        extension
    };
    let file_name = format!("{capture_id}.{extension}");
    let relative = format!("captures/{file_name}");
    let path = inner.roots.evidence_root.join("captures").join(&file_name);
    store::write_atomic_private(&path, &captured.bytes, 0o600)?;
    let sha256 = stage_core::evidence_v2::sha256_hex(&captured.bytes);
    let result = json!({
        "schema_version": 1,
        "capture_id": capture_id,
        "media_type": captured.media_type,
        "extension": extension,
        "bytes": captured.bytes.len(),
        "sha256": sha256,
        "artifact_path": relative,
        "selector": selector,
        "mode": mode,
    });
    emit_run_event(
        inner,
        request,
        "artifact.captured",
        &stage,
        Some(mode.as_str()),
        &capture_id,
        true,
        format!("capture {capture_id} captured through verified viewer"),
        json!({
            "operation": "shots.capture",
            "capture_id": result["capture_id"],
            "media_type": result["media_type"],
            "bytes": result["bytes"],
            "sha256": result["sha256"],
            "mode": mode,
        }),
        None,
    )?;
    Ok(inner.success_envelope("shots.capture", request, None, result))
}

fn input_action_value(
    descriptor: &OperationDescriptor,
    params: &Value,
) -> Result<Value, StageError> {
    let number = |key: &str| -> Result<i64, StageError> {
        params.get(key).and_then(Value::as_i64).ok_or_else(|| {
            request_error(
                ErrorCode::DriverInvalidArgument,
                format!("{} requires integer '{key}'", descriptor.name),
            )
        })
    };
    match descriptor.name {
        "input.click" | "input.move" => Ok(json!({"x": number("x")?, "y": number("y")?})),
        "input.drag" => Ok(json!({
            "x1": number("x")?,
            "y1": number("y")?,
            "x2": number("x2")?,
            "y2": number("y2")?,
        })),
        "input.type" => {
            let text = params.get("text").and_then(Value::as_str).ok_or_else(|| {
                request_error(
                    ErrorCode::DriverInvalidArgument,
                    "input.type requires 'text'",
                )
            })?;
            Ok(json!({
                "text": text,
                "text_length": text.chars().count(),
            }))
        }
        "input.key" => {
            let key = params
                .get("key")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    request_error(ErrorCode::DriverInvalidArgument, "input.key requires 'key'")
                })?;
            Ok(json!({"key": key}))
        }
        "input.combo" => {
            let keys = params
                .get("keys")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if keys.is_empty() {
                return Err(request_error(
                    ErrorCode::DriverInvalidArgument,
                    "input.combo requires a non-empty 'keys' array",
                ));
            }
            Ok(json!({"keys": keys}))
        }
        other => Ok(json!({"operation": other})),
    }
}

fn handle_input(
    inner: &Arc<DaemonInner>,
    descriptor: &OperationDescriptor,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let action = input_action_value(descriptor, &request.params)?;
    let stage = match request.params.get("stage").and_then(Value::as_str) {
        Some(stage) => stage.to_owned(),
        None => {
            let run_id = request
                .params
                .get("run_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    request_error(ErrorCode::ConfigUsageInvalid, "stage or run_id is required")
                })?;
            find_handle(inner, run_id)
                .map(|handle| handle.meta.stage.clone())
                .or_else(|| {
                    persisted_run_view(inner, run_id).and_then(|view| {
                        view.get("stage").and_then(Value::as_str).map(str::to_owned)
                    })
                })
                .ok_or_else(|| {
                    request_error(
                        ErrorCode::ConfigRunNotFound,
                        format!("run '{run_id}' not found"),
                    )
                })?
        }
    };
    let now_ms = inner.clock.monotonic_ms();
    {
        let max = inner.config.limits.max_input_ops_per_sec as usize;
        let mut times = inner
            .input_times
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while let Some(front) = times.front() {
            if now_ms.saturating_sub(*front) >= 1000 {
                times.pop_front();
            } else {
                break;
            }
        }
        if times.len() >= max.max(1) {
            let retry_after_ms = times
                .front()
                .map(|front| 1000u64.saturating_sub(now_ms.saturating_sub(*front)).max(1))
                .unwrap_or(1000);
            let mut error = request_error(
                ErrorCode::DaemonRateLimited,
                format!("input rate limit of {max} ops/s exceeded"),
            );
            error = error.with_conditional_retry(
                1,
                Vec::new(),
                "honor retry_after_ms before retrying input",
            );
            error.details = json!({
                "retry_after_ms": retry_after_ms,
                "limit": max,
            });
            return Err(error);
        }
        times.push_back(now_ms);
    }
    let (mode, engine) = engine_for_runtime(inner, &stage)?;
    let runtime = engine.lifecycle_status(&stage)?;
    if !runtime.state.accepts_jobs() {
        return Err(StageError::new(
            ErrorCode::SessionNotUp,
            Phase::Preflight,
            format!(
                "stage '{}' is {}; input requires ready or running",
                stage, runtime.state
            ),
        ));
    }
    let capability = stage_engine::platform::input_capability_for_operation(descriptor.name);
    let observation = engine.platform().mode.observation();
    let capability_result = observation
        .capability(capability)
        .map(|item| serde_json::to_value(item).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);
    let available = observation
        .capability(capability)
        .map(|result| result.status() == stage_core::mode::CapabilityStatus::Available)
        .unwrap_or(false);
    emit_run_event(
        inner,
        request,
        "input.requested",
        &stage,
        Some(mode.as_str()),
        &format!("input-{}", inner.now()),
        available,
        format!("{} requested on stage {stage}", descriptor.name),
        json!({
            "operation": descriptor.name,
            "mode": mode,
            "action": action,
            "capability": capability.as_str(),
        }),
        None,
    )?;
    if !available {
        let mut error = StageError::new(
            ErrorCode::CapabilityMissing,
            Phase::Preflight,
            format!(
                "required capability '{}' is unavailable in the observed mode result",
                capability
            ),
        );
        error.details = json!({
            "required": [{"capability": capability, "fidelity": "native"}],
            "observed": capability_result,
            "mode": mode,
        });
        return Err(error);
    }
    let receipt = engine.deliver_input(&stage, descriptor.name, action.clone())?;
    let result = receipt.result_value(capability.as_str(), &capability_result);
    emit_run_event(
        inner,
        request,
        "input.performed",
        receipt.stage(),
        Some(receipt.mode().as_str()),
        &format!("input-{}", inner.now()),
        true,
        format!("{} performed on stage {stage}", descriptor.name),
        receipt.event_data(),
        None,
    )?;
    Ok(inner.success_envelope(descriptor.name, request, None, result))
}

fn parse_event_filter_params(params: &Value) -> Result<EventFilter, StageError> {
    let category = params.get("category").and_then(Value::as_str);
    let stage = params
        .get("stage")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let run_id = params
        .get("run_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    stage_platform::events_v2::filter_from_parts(category, stage, run_id)
}

fn handle_events_list(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let filter = parse_event_filter_params(&request.params)?;
    let since = request.params.get("since_seq").and_then(Value::as_u64);
    let limit = request
        .params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(inner.config.limits.max_page_size)
        .max(1)
        .min(inner.config.limits.max_page_size.max(1));
    let page = inner.events.read_after(
        since,
        &filter,
        Some(limit),
        inner.config.limits.max_page_size,
    )?;
    let value = serde_json::to_value(&page).unwrap_or(Value::Null);
    Ok(inner.success_envelope("events.list", request, None, value))
}

pub fn serve_subscription(inner: &Arc<DaemonInner>, stream: &mut UnixStream, request: &RpcRequest) {
    let Some(descriptor) = api::operation("events.subscribe") else {
        return;
    };
    let wait_ms = request
        .params
        .get("wait_ms")
        .and_then(Value::as_u64)
        .unwrap_or(inner.config.limits.max_wait_ms)
        .min(inner.config.limits.max_wait_ms);
    let deadline_ms = inner.clock.monotonic_ms().saturating_add(wait_ms);
    let stall_ms = inner.config.limits.subscriber_write_stall_ms;
    if let Err(reason) = api::validate_params(descriptor, &request.params) {
        let mut error = request_error(ErrorCode::RequestInvalid, reason);
        error.details = json!({"operation": "events.subscribe"});
        send_subscription_error(inner, stream, request, error, stall_ms);
        return;
    }
    let filter = match parse_event_filter_params(&request.params) {
        Ok(filter) => filter,
        Err(error) => {
            send_subscription_error(inner, stream, request, error, stall_ms);
            return;
        }
    };
    let max_subs = inner.config.limits.max_subscriptions;
    let active = inner.subscriptions.load(Ordering::SeqCst);
    if active >= max_subs {
        let mut error = request_error(
            ErrorCode::DaemonRateLimited,
            format!("subscription limit of {max_subs} concurrent subscriptions reached"),
        );
        error = error.with_conditional_retry(1, Vec::new(), "close another subscription and retry");
        error.details = json!({"retry_after_ms": 1000, "limit": max_subs});
        send_subscription_error(inner, stream, request, error, stall_ms);
        return;
    }
    let since = request.params.get("since_seq").and_then(Value::as_u64);
    let mut subscription = match inner.events.subscribe(since, filter.clone()) {
        Ok(subscription) => subscription,
        Err(error) => {
            send_subscription_error(inner, stream, request, error, stall_ms);
            return;
        }
    };
    inner.subscriptions.fetch_add(1, Ordering::SeqCst);
    struct SubscriptionGuard<'a>(&'a Arc<DaemonInner>);
    impl Drop for SubscriptionGuard<'_> {
        fn drop(&mut self) {
            let (lock, cond) = &self.0.subscriptions_changed;
            let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            self.0.subscriptions.fetch_sub(1, Ordering::SeqCst);
            drop(guard);
            cond.notify_all();
        }
    }
    let _guard = SubscriptionGuard(inner);
    let heartbeat_ms = request
        .params
        .get("heartbeat_ms")
        .and_then(Value::as_u64)
        .unwrap_or(inner.config.limits.heartbeat_interval_ms);
    let ack = subscription.ack_value();
    if !write_subscriber_frame(inner, stream, &ack, stall_ms) {
        return;
    }
    let mut last_sent = subscription.last_seq();
    loop {
        if let Some(error) = subscription.overflow_error() {
            send_subscription_error(inner, stream, request, error, stall_ms);
            return;
        }
        if inner.clock.monotonic_ms() >= deadline_ms {
            send_subscription_end(inner, stream, last_sent, stall_ms);
            return;
        }
        let page = match inner.events.read_after(
            Some(last_sent),
            &filter,
            Some(inner.config.limits.max_page_size),
            inner.config.limits.max_page_size,
        ) {
            Ok(page) => page,
            Err(error) => {
                send_subscription_error(inner, stream, request, error, stall_ms);
                return;
            }
        };
        for event in &page.events {
            if event.seq <= last_sent {
                continue;
            }
            if let Some(error) = subscription.overflow_error() {
                send_subscription_error(inner, stream, request, error, stall_ms);
                return;
            }
            if inner.clock.monotonic_ms() >= deadline_ms {
                send_subscription_end(inner, stream, last_sent, stall_ms);
                return;
            }
            if !write_event_frame(inner, stream, event, stall_ms) {
                return;
            }
            last_sent = event.seq;
            subscription.mark_sent(event.seq);
        }
        if !page.has_more {
            break;
        }
    }
    loop {
        if let Some(error) = subscription.overflow_error() {
            send_subscription_error(inner, stream, request, error, stall_ms);
            return;
        }
        let now_ms = inner.clock.monotonic_ms();
        if now_ms >= deadline_ms {
            send_subscription_end(inner, stream, last_sent, stall_ms);
            return;
        }
        let remaining_ms = deadline_ms.saturating_sub(now_ms);
        let slice_ms = if heartbeat_ms > 0 {
            remaining_ms.min(heartbeat_ms)
        } else {
            remaining_ms
        };
        match subscription.next(Duration::from_millis(slice_ms)) {
            SubscriptionNext::Event(event) => {
                if event.seq > last_sent {
                    if let Some(error) = subscription.overflow_error() {
                        send_subscription_error(inner, stream, request, error, stall_ms);
                        return;
                    }
                    if !write_event_frame(inner, stream, &event, stall_ms) {
                        return;
                    }
                    last_sent = event.seq;
                }
            }
            SubscriptionNext::Timeout => {
                if let Some(error) = subscription.overflow_error() {
                    send_subscription_error(inner, stream, request, error, stall_ms);
                    return;
                }
                if inner.clock.monotonic_ms() >= deadline_ms {
                    send_subscription_end(inner, stream, last_sent, stall_ms);
                    return;
                }
                let heartbeat = json!({
                    "type": "heartbeat",
                    "next_seq": last_sent,
                    "ts_unix": inner.now(),
                });
                if !write_subscriber_frame(inner, stream, &heartbeat, stall_ms) {
                    return;
                }
            }
            SubscriptionNext::Overflow(error) => {
                send_subscription_error(inner, stream, request, error, stall_ms);
                return;
            }
            SubscriptionNext::Closed => {
                send_subscription_end(inner, stream, last_sent, stall_ms);
                return;
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum FrameWriteFailure {
    Stalled,
    Io(std::io::Error),
}

/// Write one complete JSON-lines frame using a progress stall bound, measured per write instead
/// of a total deadline. Serialization happens before touching the socket.
pub(crate) fn write_frame_stalled(
    stream: &mut UnixStream,
    frame: &Value,
    stall: Duration,
) -> Result<(), FrameWriteFailure> {
    let mut text = serde_json::to_string(frame)
        .map_err(|error| FrameWriteFailure::Io(std::io::Error::other(error)))?;
    text.push('\n');
    let stall = if stall.is_zero() {
        Duration::from_millis(1)
    } else {
        stall
    };
    stream
        .set_write_timeout(Some(stall))
        .map_err(FrameWriteFailure::Io)?;
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while offset < bytes.len() {
        match stream.write(&bytes[offset..]) {
            Ok(0) => {
                return Err(FrameWriteFailure::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write complete frame",
                )))
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(FrameWriteFailure::Stalled)
            }
            Err(error) => return Err(FrameWriteFailure::Io(error)),
        }
    }
    if let Err(error) = stream.flush() {
        return if matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) {
            Err(FrameWriteFailure::Stalled)
        } else {
            Err(FrameWriteFailure::Io(error))
        };
    }
    Ok(())
}

pub(crate) fn record_frame_stall(
    inner: &DaemonInner,
    stall_ms: u64,
    event_type: &str,
    operation: &str,
) {
    eprintln!(
        "staged: closing stalled {operation} connection after {stall_ms}ms without write progress"
    );
    let event = EventV2::new(
        inner.now(),
        0,
        event_type,
        EventCategoryV2::System,
        format!("closed {operation} connection after {stall_ms}ms without write progress"),
    )
    .with_ok(false)
    .with_action(Some(String::from("write_stalled")))
    .with_data(json!({
        "operation": operation,
        "stall_ms": stall_ms,
    }));
    if let Err(error) = inner.emit_event(event) {
        eprintln!(
            "staged: failed to record frame stall event for {operation}: {}",
            error.message
        );
    }
}

fn write_subscriber_frame(
    inner: &DaemonInner,
    stream: &mut UnixStream,
    frame: &Value,
    stall_ms: u64,
) -> bool {
    match write_frame_stalled(stream, frame, Duration::from_millis(stall_ms)) {
        Ok(()) => true,
        Err(FrameWriteFailure::Stalled) => {
            record_frame_stall(
                inner,
                stall_ms,
                "daemon.subscriber_write_stalled",
                "events.subscribe",
            );
            false
        }
        Err(FrameWriteFailure::Io(error)) => {
            stage_core::error::best_effort::<(), String>(
                Err(format!("daemon subscriber frame write: {error}")),
                "daemon.subscriber_frame_write",
            );
            false
        }
    }
}

fn write_terminal_frame_best_effort(
    inner: &DaemonInner,
    stream: &mut UnixStream,
    frame: &Value,
    stall_ms: u64,
) {
    let result = write_frame_stalled(stream, frame, Duration::from_millis(stall_ms));
    if matches!(&result, Err(FrameWriteFailure::Stalled)) {
        record_frame_stall(
            inner,
            stall_ms,
            "daemon.subscriber_write_stalled",
            "events.subscribe",
        );
    }
    stage_core::error::best_effort(result, "daemon.terminal_frame_write");
}

fn write_event_frame(
    inner: &DaemonInner,
    stream: &mut UnixStream,
    event: &EventV2,
    stall_ms: u64,
) -> bool {
    let value = serde_json::to_value(event).unwrap_or(Value::Null);
    let frame = json!({"type": "event", "seq": event.seq, "event": value});
    write_subscriber_frame(inner, stream, &frame, stall_ms)
}

fn send_subscription_end(
    inner: &DaemonInner,
    stream: &mut UnixStream,
    last_sent: u64,
    stall_ms: u64,
) {
    let frame = json!({"type": "end", "next_seq": last_sent});
    write_terminal_frame_best_effort(inner, stream, &frame, stall_ms);
}

fn send_subscription_error(
    inner: &Arc<DaemonInner>,
    stream: &mut UnixStream,
    request: &RpcRequest,
    error: StageError,
    stall_ms: u64,
) {
    let mut envelope: ErrorEnvelope = inner.failure_envelope(
        "events.subscribe",
        request,
        None,
        vec![error],
        None,
        None,
        None,
    );
    let retry_after = envelope
        .primary_error()
        .and_then(|item| item.details.get("retry_after_ms"))
        .cloned();
    envelope.operation = String::from("events.subscribe");
    let mut frame = inner
        .finalize_response(request.id.clone(), envelope, false)
        .into_value();
    if let Some(object) = frame.as_object_mut() {
        object.insert(String::from("type"), json!("error"));
        if let Some(retry) = retry_after {
            object.insert(String::from("retry_after_ms"), retry);
        }
    }
    write_terminal_frame_best_effort(inner, stream, &frame, stall_ms);
}

fn handle_evidence_list(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let bundles = stage_core::evidence_v2::list_bundles(&inner.roots.evidence_root)?;
    let mut runs: Vec<Value> = bundles
        .into_iter()
        .filter(|summary| {
            request
                .params
                .get("mode")
                .and_then(Value::as_str)
                .map(|mode| summary.mode.as_str() == mode)
                .unwrap_or(true)
        })
        .map(|summary| {
            json!({
                "schema_version": 2,
                "run_id": summary.run_id,
                "mode": summary.mode,
                "result": summary.result,
                "verified": summary.verified,
                "bundle_dir": format!("runs/{}/{}", summary.mode, summary.run_id),
            })
        })
        .collect();
    runs.sort_by(|a, b| {
        b.get("run_id")
            .and_then(Value::as_str)
            .cmp(&a.get("run_id").and_then(Value::as_str))
    });
    if let Some(cursor) = request.params.get("cursor").and_then(Value::as_str) {
        let Some(index) = runs
            .iter()
            .position(|item| item.get("run_id").and_then(Value::as_str) == Some(cursor))
        else {
            return Err(request_error(
                ErrorCode::RequestInvalid,
                format!("unknown evidence cursor '{cursor}'"),
            ));
        };
        runs.drain(..=index);
    }
    let limit = request
        .params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(inner.config.limits.max_page_size)
        .max(1)
        .min(inner.config.limits.max_page_size.max(1));
    let has_more = runs.len() > limit;
    runs.truncate(limit);
    let next_cursor = if has_more {
        runs.last()
            .and_then(|item| item.get("run_id").and_then(Value::as_str))
            .map(str::to_owned)
    } else {
        None
    };
    Ok(inner.success_envelope(
        "evidence.list",
        request,
        None,
        json!({
            "schema_version": 2,
            "runs": runs,
            "has_more": has_more,
            "next_cursor": next_cursor,
        }),
    ))
}

fn find_bundle(
    inner: &DaemonInner,
    id: &str,
) -> Result<Option<(stage_core::evidence_v2::BundleSummary, PathBuf)>, StageError> {
    let bundles = stage_core::evidence_v2::list_bundles(&inner.roots.evidence_root)?;
    Ok(bundles
        .into_iter()
        .find(|summary| summary.run_id == id)
        .map(|summary| {
            let path = summary.path.clone();
            (summary, path)
        }))
}

fn handle_evidence_show(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let id = request
        .params
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| request_error(ErrorCode::RequestInvalid, "id is required"))?;
    let Some((summary, path)) = find_bundle(inner, id)? else {
        return Err(request_error(
            ErrorCode::ConfigBundleMissing,
            format!("evidence bundle '{id}' was not found"),
        ));
    };
    let section = request
        .params
        .get("section")
        .and_then(Value::as_str)
        .unwrap_or("summary");
    let files = [
        ("summary", "run.json"),
        ("verdict", "verdict.json"),
        ("cleanup", "cleanup.json"),
        ("tests", "verdict.json"),
        ("measurements", "measurements.json"),
        ("events", "events.ndjson"),
        ("artifacts", "artifacts/manifest.json"),
    ];
    let mut selected: Vec<(&str, &str)> = Vec::new();
    for (name, file) in files {
        if section == "all" || section == name {
            selected.push((name, file));
        }
    }
    let mut contents = serde_json::Map::new();
    for (name, file) in selected {
        if let Ok(text) = fs::read_to_string(path.join(file)) {
            let value = match serde_json::from_str(&text) {
                Ok(parsed) => parsed,
                Err(_) => Value::String(text),
            };
            contents.insert(String::from(name), value);
        }
    }
    let result = json!({
        "schema_version": 2,
        "run_id": summary.run_id,
        "mode": summary.mode,
        "verified": summary.verified,
        "result": summary.result,
        "bundle_dir": format!("runs/{}/{}", summary.mode, summary.run_id),
        "section": section,
        "sections": contents,
    });
    Ok(inner.success_envelope("evidence.show", request, Some(summary.run_id), result))
}

fn handle_evidence_export(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let id = request
        .params
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| request_error(ErrorCode::RequestInvalid, "id is required"))?;
    let Some((summary, _path)) = find_bundle(inner, id)? else {
        return Err(request_error(
            ErrorCode::ConfigBundleMissing,
            format!("evidence bundle '{id}' was not found"),
        ));
    };
    emit_run_event(
        inner,
        request,
        "evidence.export_requested",
        "evidence",
        None,
        &summary.run_id,
        true,
        format!("evidence export requested for {}", summary.run_id),
        json!({"operation": "evidence.export", "run_id": summary.run_id}),
        None,
    )?;
    let export = json!({
        "schema_version": 2,
        "kind": "stage.evidence.export",
        "run_id": summary.run_id,
        "mode": summary.mode,
        "result": summary.result,
        "verified": summary.verified,
        "redacted": true,
        "trust": "local",
    });
    let out_present = match request.params.get("out").and_then(Value::as_str) {
        Some(out) => {
            let path = PathBuf::from(out);
            if !path.is_absolute() {
                return Err(request_error(
                    ErrorCode::RequestInvalid,
                    "evidence export out must be an absolute path resolved by the client",
                ));
            }
            let mut text = serde_json::to_string_pretty(&export).unwrap_or_default();
            text.push('\n');
            store::write_atomic_user(&path, text.as_bytes())?;
            true
        }
        None => false,
    };
    emit_run_event(
        inner,
        request,
        "evidence.exported",
        "evidence",
        None,
        &summary.run_id,
        true,
        format!("evidence exported for {}", summary.run_id),
        json!({"operation": "evidence.export", "run_id": summary.run_id, "out": out_present}),
        None,
    )?;
    Ok(inner.success_envelope(
        "evidence.export",
        request,
        Some(summary.run_id),
        json!({
            "schema_version": 2,
            "run_id": request.params.get("id").and_then(Value::as_str),
            "redacted": true,
            "written": out_present,
        }),
    ))
}

fn handle_approvals_list(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let status = request.params.get("status").and_then(Value::as_str);
    let cursor = request.params.get("cursor").and_then(Value::as_str);
    let limit = request
        .params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(inner.config.limits.max_page_size)
        .max(1)
        .min(inner.config.limits.max_page_size.max(1));
    let records: Vec<ApprovalRecord> = {
        let records = inner
            .approvals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        records
            .iter()
            .filter(|record| status.map(|value| record.status == value).unwrap_or(true))
            .cloned()
            .collect()
    };
    let mut filtered = records;
    if let Some(cursor) = cursor {
        let Some(index) = filtered.iter().position(|record| record.id == cursor) else {
            return Err(request_error(
                ErrorCode::RequestInvalid,
                format!("unknown approvals cursor '{cursor}'"),
            ));
        };
        filtered.drain(..=index);
    }
    let has_more = filtered.len() > limit;
    filtered.truncate(limit);
    let next_cursor = if has_more {
        filtered.last().map(|record| record.id.clone())
    } else {
        None
    };
    let approvals: Vec<Value> = filtered
        .iter()
        .map(|record| serde_json::to_value(record).unwrap_or(Value::Null))
        .collect();
    Ok(inner.success_envelope(
        "approvals.list",
        request,
        None,
        json!({
            "schema_version": 1,
            "approvals": approvals,
            "next_cursor": next_cursor,
            "has_more": has_more,
        }),
    ))
}

fn handle_approvals_request(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let kind = request
        .params
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("helper_action")
        .to_owned();
    let summary = request
        .params
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let seq = inner.run_counter.fetch_add(1, Ordering::SeqCst);
    let record = ApprovalRecord {
        id: format!("approval-{}-{seq}", inner.now()),
        kind,
        summary,
        stage: request
            .params
            .get("stage")
            .and_then(Value::as_str)
            .map(str::to_owned),
        mode: request
            .params
            .get("mode")
            .and_then(Value::as_str)
            .map(str::to_owned),
        requester: request.owner.clone().unwrap_or_default(),
        status: String::from("pending"),
        created_at_unix: inner.now(),
    };
    let mut event = EventV2::new(
        inner.now(),
        0,
        "approval.requested",
        EventCategoryV2::Approval,
        format!("approval request {} created", record.id),
    )
    .with_stage(record.stage.clone())
    .with_mode(record.mode.clone())
    .with_actor(request.owner.clone())
    .with_action(Some(String::from("request")))
    .with_data(json!({
        "approval_id": record.id,
        "kind": record.kind,
        "requester": record.requester,
    }));
    event = event.with_correlation(request.correlation_id.clone(), request.request_id.clone());
    inner.emit_event(event)?;
    let mut records = inner
        .approvals
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    stage_platform::approvals::append_wal(&inner.roots.state_root, &record)?;
    let mut candidate = records.clone();
    candidate.push(record.clone());
    stage_platform::approvals::publish_snapshot(&inner.roots.state_root, &candidate)?;
    stage_platform::approvals::compact_wal(&inner.roots.state_root)?;
    records.push(record.clone());
    let value = serde_json::to_value(&record).unwrap_or(Value::Null);
    Ok(inner.success_envelope("approvals.request", request, None, value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use stage_core::evidence_v2::BackendIdentity;
    use stage_core::mode::ModeId;
    use stage_engine::journal::JournalRunRecord;

    #[test]
    fn run_view_from_journal_stamps_backend_error_on_unreadable_envelope() {
        let record = JournalRunRecord {
            run_id: String::from("run-20261220T160000Z-a1b2c3d4"),
            op_id: String::from("op-1"),
            op_kind: String::from("stage.test"),
            stage: String::from("demo"),
            mode: ModeId::Twin,
            owner: String::from("owner-a"),
            params_hash: String::from("hash"),
            idempotency_scope: None,
            created_at_unix: 10,
            updated_at_unix: 20,
            completed: true,
            outcome: Some(json!({"envelope": {"not": "an envelope"}})),
            failure: None,
            cleanup: None,
        };
        let backend = BackendIdentity {
            kind: String::from("fake"),
            version: Some(String::from("test")),
        };
        let view = run_view_from_journal(&record, &backend);
        let envelope = &view["envelope"];
        assert_eq!(envelope["ok"], false, "{view}");
        assert_eq!(envelope["backend"]["kind"], "fake", "{view}");
        assert_eq!(envelope["backend_kind"], "fake", "{view}");
        assert_eq!(view["state"], "failed", "{view}");
    }
}
