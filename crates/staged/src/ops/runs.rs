use super::*;

pub(crate) fn parse_selection(params: &Value) -> Result<Vec<String>, StageError> {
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

pub(crate) fn request_wait_timeout(inner: &DaemonInner, params: &Value, key: &str) -> u64 {
    params
        .get(key)
        .and_then(Value::as_u64)
        .unwrap_or(inner.config.limits.max_wait_ms)
        .min(inner.config.limits.max_wait_ms)
}

pub(crate) fn resolve_run_timeout(
    inner: &DaemonInner,
    params: &Value,
) -> Result<Option<u64>, StageError> {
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

pub(crate) type RunExecutor =
    Box<dyn FnOnce(&Arc<RunHandle>) -> Result<FinishedRun, StageError> + Send>;

#[expect(
    clippy::too_many_arguments,
    reason = "single-run admission carries request, run identity, selection, executor and wait policy"
)]
pub(crate) fn spawn_single_run(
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

pub(crate) fn record_finished_metrics(
    inner: &DaemonInner,
    handle: &RunHandle,
    finished: &FinishedRun,
) {
    let mode = handle.meta.mode.as_deref().unwrap_or("unknown");
    let result = finished.result.as_deref().unwrap_or("unknown");
    let now = inner.now();
    let duration_ms = now
        .saturating_sub(handle.meta.started_at_unix)
        .saturating_mul(1000);
    let mut tests: Vec<(String, String)> = Vec::new();
    let mut capture_failed = false;
    if let Some(run_id) = finished
        .bundle_id
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        if let Ok(verdict_text) = fs::read_to_string(
            inner
                .roots
                .evidence_root
                .join("runs")
                .join(mode)
                .join(run_id)
                .join("verdict.json"),
        ) {
            if let Ok(value) = serde_json::from_str::<Value>(&verdict_text) {
                if let Some(items) = value.get("tests").and_then(Value::as_array) {
                    for item in items {
                        let status = item
                            .get("status")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_owned();
                        tests.push((String::from("test"), status));
                    }
                }
            }
        }
        if let Ok(capture_text) = fs::read_to_string(
            inner
                .roots
                .evidence_root
                .join("runs")
                .join(mode)
                .join(run_id)
                .join("capture.json"),
        ) {
            if let Ok(value) = serde_json::from_str::<Value>(&capture_text) {
                if let Some(items) = value.get("decisions").and_then(Value::as_array) {
                    capture_failed = items
                        .iter()
                        .any(|item| item.get("status").and_then(Value::as_str) == Some("failed"));
                }
            }
        }
    }
    let test_refs: Vec<(&str, &str)> = tests
        .iter()
        .map(|(kind, status)| (kind.as_str(), status.as_str()))
        .collect();
    let cleanup_failed = matches!(
        finished.cleanup_status.as_deref(),
        Some("failed") | Some("degraded")
    );
    inner.record_run_metrics(
        mode,
        result,
        duration_ms,
        &test_refs,
        cleanup_failed,
        capture_failed,
    );
}

pub(crate) fn finish_run(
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
    record_finished_metrics(inner, handle, &finished);
    handle.finish(finished);
    stage_core::error::best_effort(
        refresh_pending_recovery(inner, None),
        "daemon.finish_run_refresh_pending_recovery",
    );
}

pub(crate) fn handle_tests_run(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    scope: Option<&IdempotencyScope>,
) -> Result<ErrorEnvelope, StageError> {
    let loaded = load_manifest(inner, &request.params)?;
    let requested_modes = requested_modes_from_params(&request.params)?;
    let outcome = build_plan_for(&loaded, &request.params, requested_modes.clone())?;
    let plan = outcome.plan;
    if !outcome.errors.is_empty() {
        let plan_value = json_value(&plan)?;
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
                match &result {
                    Ok(_) => worker_inner.note_bundle_published(mode, &handle.meta.run_id),
                    // A failed run may leave partial staging bytes: rescan on the next cadence.
                    Err(_) => worker_inner.note_evidence_mutated(),
                }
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
pub(crate) fn spawn_matrix_run(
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
                if finished.bundle_id.is_some() {
                    worker_inner.note_bundle_published(*mode, child_id);
                } else {
                    worker_inner.note_evidence_mutated();
                }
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

pub(crate) fn extract_bundle_capabilities(
    bundle_id: &Option<String>,
    inner: &DaemonInner,
) -> Value {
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

pub(crate) fn matrix_summary(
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

pub(crate) fn handle_runs_start(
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
            Some(json_value(&outcome.plan)?),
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

pub(crate) fn low_level_finished(
    run_id: &str,
    outcome: &LowLevelRunOutcome,
) -> Result<FinishedRun, StageError> {
    let value = json_value(outcome)?;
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

pub(crate) fn envelope_from_persisted_view(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
    operation: &str,
    run_id: &str,
    view: &Value,
) -> Result<Option<Value>, StageError> {
    let Some(envelope) = view.get("envelope").cloned() else {
        return Ok(None);
    };
    if !envelope.is_object() {
        return Ok(None);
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
            object.insert(String::from("backend"), json_value(&inner.backend)?);
        }
    }
    Ok(Some(value))
}

pub(crate) fn handle_runs_wait(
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
                envelope_from_persisted_view(inner, request, "runs.wait", run_id, &view)?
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

pub(crate) fn run_stale_error(run_id: &str, view: &Value) -> StageError {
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

pub(crate) fn handle_runs_cancel(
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
                    envelope_from_persisted_view(inner, request, "runs.cancel", run_id, &view)?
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

pub(crate) fn handle_runs_list(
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

pub(crate) fn handle_runs_show(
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

pub(crate) fn alias_child_view(handle: &Arc<RunHandle>, child_id: &str) -> Value {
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

pub(crate) fn run_view_from_handle(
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

pub(crate) fn run_view_from_journal(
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

pub(crate) fn run_view_from_bundle(summary: &stage_core::evidence_v2::BundleSummary) -> Value {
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

pub(crate) fn all_run_views(inner: &DaemonInner) -> Vec<Value> {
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

pub(crate) fn persisted_run_view(inner: &DaemonInner, run_id: &str) -> Option<Value> {
    all_run_views(inner)
        .into_iter()
        .find(|view| view.get("run_id").and_then(Value::as_str) == Some(run_id))
}

pub(crate) fn handle_shot(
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
    let before = DaemonInner::evidence_file_len(&path);
    if let Err(error) = store::write_atomic_private(&path, &captured.bytes, 0o600) {
        inner.note_evidence_mutated();
        return Err(error);
    }
    inner.note_file_changed(&path, before);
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

pub(crate) fn input_action_value(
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

pub(crate) fn handle_input(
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
        .map(json_value)
        .transpose()?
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

pub(crate) fn parse_event_filter_params(params: &Value) -> Result<EventFilter, StageError> {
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

pub(crate) fn handle_events_list(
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
    let value = json_value(&page)?;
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
            if !write_event_frame(inner, stream, request, event, stall_ms) {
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
                    if !write_event_frame(inner, stream, request, &event, stall_ms) {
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

/// Build the frame for one event, scrubbed at the subscription's redaction boundary.
pub(crate) fn event_frame_value<T: serde::Serialize + ?Sized>(
    redactor: &stage_core::redact::Redactor,
    seq: u64,
    event: &T,
) -> Result<Value, StageError> {
    let value = redactor.scrub_value(&json_value(event)?);
    Ok(json!({"type": "event", "seq": seq, "event": value}))
}

/// Write one event frame. Subscription frames bypass the response boundary, so this is their
/// redaction boundary; it runs on this connection's thread, holding no event-log lock. An event
/// that cannot be serialised ends the subscription with an error frame, never `"event": null`.
fn write_event_frame(
    inner: &Arc<DaemonInner>,
    stream: &mut UnixStream,
    request: &RpcRequest,
    event: &EventV2,
    stall_ms: u64,
) -> bool {
    match event_frame_value(&inner.redactor, event.seq, event) {
        Ok(frame) => write_subscriber_frame(inner, stream, &frame, stall_ms),
        Err(error) => {
            send_subscription_error(inner, stream, request, error, stall_ms);
            false
        }
    }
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

pub(crate) fn send_subscription_error(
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
