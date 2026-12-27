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
use stage_platform::evidence_archive;
use stage_platform::evidence_ops;
use stage_platform::store;

use crate::daemon::{
    run_meta_for, stamp_envelope_backend, ApprovalRecord, DaemonInner, DaemonResponse,
    PendingRecovery, RunMetaInput,
};
use crate::runs::{finished_from_error, finished_from_outcome, FinishedRun, RunHandle};

mod approvals;
mod doctor;
mod evidence;
mod health;
mod inventory;
mod lifecycle;
mod logs;
mod runs;

pub(crate) use self::approvals::*;
pub(crate) use self::doctor::*;
pub(crate) use self::evidence::*;
pub(crate) use self::health::*;
pub(crate) use self::inventory::*;
pub(crate) use self::lifecycle::*;
pub(crate) use self::logs::*;
pub(crate) use self::runs::*;

fn request_error(code: ErrorCode, message: impl Into<String>) -> StageError {
    StageError::new(code, Phase::Parse, message)
}

/// Serialise a value that goes into a response or frame. A value that cannot be serialised is
/// an internal failure, never an empty (`null`) payload that reads as "nothing to report".
pub(crate) fn json_value<T: serde::Serialize + ?Sized>(value: &T) -> Result<Value, StageError> {
    serde_json::to_value(value).map_err(|error| {
        StageError::new(
            ErrorCode::HarnessInternalError,
            Phase::Execute,
            format!("serialize response value: {error}"),
        )
    })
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
        "doctor" | "doctor.run" => handle_doctor(inner, request),
        "doctor.fix" => handle_doctor_fix(inner, request),
        "doctor.bundle" => handle_doctor_bundle(inner, request),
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
        "evidence.verify" => handle_evidence_verify(inner, request),
        "evidence.artifacts" => handle_evidence_artifacts(inner, request),
        "evidence.measurements" => handle_evidence_measurements(inner, request),
        "evidence.pin" => handle_evidence_pin(inner, request),
        "evidence.unpin" => handle_evidence_unpin(inner, request),
        "evidence.prune" => handle_evidence_prune(inner, request),
        "evidence.export" => handle_evidence_export(inner, request),
        "evidence.import" => handle_evidence_import(inner, request),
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
    let plan_value = json_value(&outcome.plan)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use stage_core::evidence_v2::BackendIdentity;

    struct Unserialisable;

    impl serde::Serialize for Unserialisable {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("cannot serialise"))
        }
    }

    #[test]
    fn an_unserialisable_value_is_an_internal_error_not_null() {
        let error = json_value(&Unserialisable).unwrap_err();
        assert_eq!(error.code, ErrorCode::HarnessInternalError);
        assert!(
            error.message.contains("cannot serialise"),
            "{}",
            error.message
        );
        assert_eq!(json_value(&json!({"a": 1})).unwrap(), json!({"a": 1}));
    }

    #[test]
    fn an_unserialisable_event_has_no_frame() {
        let redactor = stage_platform::config::neutral_redactor().unwrap();
        let error = event_frame_value(&redactor, 7, &Unserialisable).unwrap_err();
        assert_eq!(error.code, ErrorCode::HarnessInternalError);
        let frame = event_frame_value(&redactor, 7, &json!({"k": "v"})).unwrap();
        assert_eq!(frame["type"], "event");
        assert_eq!(frame["seq"], 7);
        assert_eq!(frame["event"], json!({"k": "v"}));
    }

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
