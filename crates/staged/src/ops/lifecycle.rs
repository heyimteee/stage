use super::*;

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
        skipped: Vec::new(),
        errors: Vec::new(),
    };
    for engine in &engines {
        let report = engine.recover(now, inner.config.stale_staging_secs)?;
        merged.recovered_staging.extend(report.recovered_staging);
        merged
            .recovered_operations
            .extend(report.recovered_operations);
        merged.skipped.extend(report.skipped);
        merged.errors.extend(report.errors);
    }
    if let Some(error) = merged.errors.first() {
        return Err(error.clone());
    }
    Ok(merged)
}

pub(crate) fn recovery_inspection_error(operation: &str, cause: &StageError) -> StageError {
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

pub(crate) fn recovery_required_error(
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

pub(crate) fn pending_operation_active_in_daemon(
    inner: &DaemonInner,
    op: &PendingOperation,
) -> bool {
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

pub(crate) fn is_engine_admission_operation(operation: &str) -> bool {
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

pub(crate) fn ensure_recovered_for_admission(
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

pub(crate) fn synthetic_request(op: &str) -> RpcRequest {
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

pub(crate) fn recorded_failure_envelope(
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

pub(crate) fn resolve_interrupted_mutation_envelope(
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

pub(crate) fn modes_report_value(inner: &DaemonInner) -> Value {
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

pub(crate) fn handle_stages_list(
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

pub(crate) fn stage_known(inner: &DaemonInner, stage: &str) -> bool {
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

pub(crate) fn handle_stages_show(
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

pub(crate) fn handle_leases_status(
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

pub(crate) fn handle_stages_up(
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

pub(crate) fn handle_stages_down(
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
