use super::*;

pub(crate) fn required_param_str<'a>(
    request: &'a RpcRequest,
    name: &str,
) -> Result<&'a str, StageError> {
    request
        .params
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| request_error(ErrorCode::RequestInvalid, format!("{name} is required")))
}

pub(crate) fn evidence_param_u64(
    request: &RpcRequest,
    name: &str,
) -> Result<Option<u64>, StageError> {
    match request.params.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number.as_u64().map(Some).ok_or_else(|| {
            request_error(
                ErrorCode::RequestInvalid,
                format!("{name} must be a non-negative integer"),
            )
        }),
        Some(Value::String(text)) => evidence_ops::parse_bytes(text).map(Some),
        Some(_) => Err(request_error(
            ErrorCode::RequestInvalid,
            format!("{name} must be a number or size string"),
        )),
    }
}

pub(crate) fn emit_evidence_event(
    inner: &DaemonInner,
    request: &RpcRequest,
    event_type: &str,
    message: impl Into<String>,
    data: Value,
) -> Result<EventV2, StageError> {
    emit_run_event_category(
        inner,
        request,
        event_type,
        EventCategoryV2::Evidence,
        message,
        data,
    )
}

pub(crate) fn emit_run_event_category(
    inner: &DaemonInner,
    request: &RpcRequest,
    event_type: &str,
    category: EventCategoryV2,
    message: impl Into<String>,
    data: Value,
) -> Result<EventV2, StageError> {
    let event = EventV2::new(inner.now(), 0, event_type, category, message)
        .with_actor(request.owner.clone())
        .with_action(Some(String::from(event_type)))
        .with_correlation(request.correlation_id.clone(), request.request_id.clone())
        .with_data(data);
    inner.emit_event(event)
}

pub(crate) fn handle_evidence_list(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let kind = request
        .params
        .get("kind")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let mode = match request.params.get("mode").and_then(Value::as_str) {
        Some(text) => Some(evidence_ops::parse_mode_filter(text)?),
        None => None,
    };
    let result = match request.params.get("result").and_then(Value::as_str) {
        Some(text) => Some(evidence_ops::parse_result_filter(text)?),
        None => None,
    };
    let since_unix = match request.params.get("since") {
        None | Some(Value::Null) => None,
        Some(Value::Number(number)) => number.as_u64(),
        Some(Value::String(text)) => Some(evidence_ops::parse_since(text)?),
        Some(_) => {
            return Err(request_error(
                ErrorCode::RequestInvalid,
                "since must be a timestamp string or unix seconds",
            ))
        }
    };
    let limit = request
        .params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(inner.config.limits.max_page_size)
        .max(1)
        .min(inner.config.limits.max_page_size.max(1));
    let query = evidence_ops::EvidenceQuery {
        kind,
        mode,
        result,
        since_unix,
        limit,
        cursor: request
            .params
            .get("cursor")
            .and_then(Value::as_str)
            .map(str::to_owned),
    };
    let value = evidence_ops::list_evidence(&inner.roots.evidence_root, &query)?;
    Ok(inner.success_envelope("evidence.list", request, None, value))
}

pub(crate) fn handle_evidence_show(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let id = required_param_str(request, "id")?;
    let section = request
        .params
        .get("section")
        .and_then(Value::as_str)
        .unwrap_or("summary");
    let value = evidence_ops::show_evidence(&inner.roots.evidence_root, id, section)?;
    let run_id = value
        .get("run_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(inner.success_envelope("evidence.show", request, run_id, value))
}

pub(crate) fn handle_evidence_verify(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let id = required_param_str(request, "id")?;
    let value = evidence_ops::verify_evidence(&inner.roots.evidence_root, id)?;
    let run_id = value
        .get("run_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(inner.success_envelope("evidence.verify", request, run_id, value))
}

pub(crate) fn handle_evidence_artifacts(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let id = required_param_str(request, "id")?;
    let verify = request
        .params
        .get("verify")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let value = evidence_ops::artifact_evidence(&inner.roots.evidence_root, id, verify)?;
    let run_id = value
        .get("run_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(inner.success_envelope("evidence.artifacts", request, run_id, value))
}

pub(crate) fn handle_evidence_measurements(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let id = required_param_str(request, "id")?;
    let test = request.params.get("test").and_then(Value::as_str);
    let value = evidence_ops::measurement_evidence(&inner.roots.evidence_root, id, test)?;
    let run_id = value
        .get("run_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(inner.success_envelope("evidence.measurements", request, run_id, value))
}

pub(crate) fn handle_evidence_pin(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let id = required_param_str(request, "id")?;
    let reason = required_param_str(request, "reason")?;
    let until = request.params.get("until").and_then(Value::as_str);
    let now = inner.now();
    let pins = evidence_ops::pins_path(&inner.roots.evidence_root);
    let value = track_evidence_file(inner, &pins, || {
        evidence_ops::pin_evidence(&inner.roots.evidence_root, id, reason, until, now)
    })?;
    emit_evidence_event(
        inner,
        request,
        "evidence.pinned",
        format!("evidence pinned for {id}"),
        json!({"run_id": id, "until": until, "has_expiry": until.is_some()}),
    )?;
    Ok(inner.success_envelope("evidence.pin", request, Some(id.to_owned()), value))
}

pub(crate) fn handle_evidence_unpin(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let id = required_param_str(request, "id")?;
    let pins = evidence_ops::pins_path(&inner.roots.evidence_root);
    let value = track_evidence_file(inner, &pins, || {
        evidence_ops::unpin_evidence(&inner.roots.evidence_root, id)
    })?;
    emit_evidence_event(
        inner,
        request,
        "evidence.unpinned",
        format!("evidence unpinned for {id}"),
        json!({"run_id": id}),
    )?;
    Ok(inner.success_envelope("evidence.unpin", request, Some(id.to_owned()), value))
}

pub(crate) fn handle_evidence_prune(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let dry_run = request
        .params
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let confirm = request
        .params
        .get("confirm")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !dry_run && !confirm {
        return Err(request_error(
            ErrorCode::RequestInvalid,
            "evidence.prune apply requires confirm:true (or dry_run:true for a no-mutation plan)",
        ));
    }
    let kind = request
        .params
        .get("kind")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let keep = request
        .params
        .get("keep")
        .and_then(Value::as_u64)
        .map(|value| value as usize);
    let keep_completed = request
        .params
        .get("keep_completed")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .or(keep);
    let keep_failed = request
        .params
        .get("keep_failed")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .or(keep);
    let max_age_secs = match request.params.get("older_than") {
        Some(Value::Number(number)) => Some(
            number
                .as_u64()
                .ok_or_else(|| {
                    request_error(ErrorCode::RequestInvalid, "older_than must be non-negative")
                })?
                .saturating_mul(24 * 60 * 60),
        ),
        Some(Value::String(text)) => Some(evidence_ops::parse_duration_secs(text)?),
        Some(Value::Null) | None => request
            .params
            .get("older_than_days")
            .and_then(Value::as_u64)
            .map(|days| days.saturating_mul(24 * 60 * 60)),
        Some(_) => {
            return Err(request_error(
                ErrorCode::RequestInvalid,
                "older_than must be a day count or duration string",
            ))
        }
    };
    let max_bytes = evidence_param_u64(request, "max_bytes")?;
    let force = request
        .params
        .get("force")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let options = evidence_ops::PruneOptions {
        kind,
        keep_completed,
        keep_failed,
        max_age_secs,
        max_bytes,
        dry_run,
        force,
    };
    let now = inner.now();
    let events = inner.events.clone();
    let pruned = evidence_ops::prune_evidence_shared(
        &inner.roots.evidence_root,
        &options,
        now,
        &events,
        |mut event| {
            event.actor = request.owner.clone();
            event.correlation_id = request.correlation_id.clone();
            event.request_id = request.request_id.clone();
            inner.emit_event(event)
        },
    );
    if !dry_run {
        // Pruning deletes an arbitrary set of bundles and files; rescan on the next cadence.
        inner.note_evidence_mutated();
    }
    let value = pruned?;
    if !dry_run {
        let entries = value
            .get("entries")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0) as u64;
        {
            let mut metrics = inner
                .metrics
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            metrics.record_prune(entries);
        }
        inner.persist_metrics_state();
    }
    Ok(inner.success_envelope("evidence.prune", request, None, value))
}

pub(crate) fn handle_evidence_export(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let id = required_param_str(request, "id")?;
    let out_param = request.params.get("out").and_then(Value::as_str);
    let out_path = match out_param {
        Some(out) => {
            let path = PathBuf::from(out);
            if !path.is_absolute() {
                return Err(request_error(
                    ErrorCode::RequestInvalid,
                    "evidence export out must be an absolute path resolved by the client",
                ));
            }
            Some(path)
        }
        None => None,
    };
    let format = match request.params.get("format").and_then(Value::as_str) {
        Some(value) => value.to_owned(),
        None => match evidence_ops::resolve_bundle(&inner.roots.evidence_root, id) {
            Ok(evidence_ops::ResolvedBundle::Legacy { .. }) => String::from("json"),
            _ => String::from("bundle"),
        },
    };
    let include_logs = request
        .params
        .get("include_logs")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_artifacts = request
        .params
        .get("include_artifacts")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_visual = request
        .params
        .get("include_visual")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_events = request
        .params
        .get("include_events")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(evidence_archive::EXPORT_MAX_EVENTS_DEFAULT);
    emit_evidence_event(
        inner,
        request,
        "evidence.export_requested",
        format!("evidence export requested for {id}"),
        json!({"operation": "evidence.export"}),
    )?;
    let now = inner.now();
    let redactor = &inner.redactor;
    let (export_json, bytes) = if format == "json" {
        let resolved = evidence_ops::resolve_bundle(&inner.roots.evidence_root, id)?;
        let verdict_value = match resolved {
            evidence_ops::ResolvedBundle::V2 { verified, .. } => {
                serde_json::to_value(&verified.verdict).unwrap_or(Value::Null)
            }
            evidence_ops::ResolvedBundle::Legacy { verdict, .. } => verdict,
        };
        let redacted = redactor.scrub_value(&verdict_value);
        let json_value = json!({
            "schema_version": 1,
            "kind": "stage.evidence.export",
            "exported_at_unix": now,
            "source_run_id": id,
            "artifact": redacted,
            "redacted": true,
            "rules_version": stage_core::redact::REDACTION_RULES_VERSION,
        });
        let mut text = serde_json::to_string_pretty(&json_value).map_err(|error| {
            request_error(
                ErrorCode::HarnessInternalError,
                format!("export json: {error}"),
            )
        })?;
        text.push('\n');
        let byte_len = u64::try_from(text.len()).unwrap_or(u64::MAX);
        if let Some(path) = &out_path {
            if inside_evidence_root(inner, path) {
                track_evidence_file(inner, path, || {
                    stage_platform::store::write_atomic_user(path, text.as_bytes())
                })?;
            } else {
                stage_platform::store::write_atomic_user(path, text.as_bytes())?;
            }
        }
        (json_value, byte_len)
    } else if format == "bundle" {
        let options = evidence_archive::ExportOptions {
            format: evidence_archive::ExportFormat::Bundle,
            include_logs,
            include_artifacts,
            include_visual,
            include_events,
            ..evidence_archive::ExportOptions::default()
        };
        if let Some(path) = &out_path {
            let write = || {
                evidence_archive::write_export_file_counted(
                    &inner.roots.evidence_root,
                    id,
                    path,
                    &options,
                    redactor,
                    now,
                )
            };
            if inside_evidence_root(inner, path) {
                track_evidence_file(inner, path, write)?
            } else {
                write()?
            }
        } else {
            evidence_archive::export_archive_stream_count(
                &inner.roots.evidence_root,
                id,
                &options,
                redactor,
                now,
            )?
        }
    } else {
        return Err(request_error(
            ErrorCode::RequestInvalid,
            format!("unsupported export format '{format}' (expected json or bundle)"),
        ));
    };
    {
        let mut metrics = inner
            .metrics
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        metrics.record_export();
    }
    inner.persist_metrics_state();
    emit_evidence_event(
        inner,
        request,
        "evidence.exported",
        format!("evidence exported for {id}"),
        json!({"operation": "evidence.export", "out": out_path.is_some(), "format": format}),
    )?;
    let export_id = export_json
        .get("export_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(inner.success_envelope(
        "evidence.export",
        request,
        Some(id.to_owned()),
        json!({
            "schema_version": 2,
            "run_id": id,
            "export_id": export_id,
            "format": format,
            "redacted": true,
            "written": out_path.is_some(),
            "bytes": bytes,
            "selection": {
                "include_logs": include_logs,
                "include_artifacts": include_artifacts,
                "include_visual": include_visual,
                "include_events": include_events,
            },
            "export": export_json,
        }),
    ))
}

pub(crate) fn handle_evidence_import(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    let file = required_param_str(request, "file")?;
    let file_path = PathBuf::from(file);
    if !file_path.is_absolute() {
        return Err(request_error(
            ErrorCode::RequestInvalid,
            "evidence import file must be an absolute path resolved by the client",
        ));
    }
    let target_root = match request.params.get("target").and_then(Value::as_str) {
        Some(target) => {
            let path = PathBuf::from(target);
            if !path.is_absolute() {
                return Err(request_error(
                    ErrorCode::RequestInvalid,
                    "evidence import target must be an absolute path",
                ));
            }
            path
        }
        None => inner.roots.evidence_root.clone(),
    };
    let now = inner.now();
    let redactor = &inner.redactor;
    let into_evidence_root = matches!(
        (
            std::fs::canonicalize(&target_root),
            std::fs::canonicalize(&inner.roots.evidence_root),
        ),
        (Ok(target), Ok(own)) if target == own
    );
    let imported =
        evidence_archive::import_evidence_archive(&target_root, &file_path, redactor, now);
    if into_evidence_root {
        match &imported {
            Ok(value) => match value.get("bundle_dir").and_then(Value::as_str) {
                Some(relative) => inner.note_bundle_dir(&target_root.join(relative)),
                None => inner.note_evidence_mutated(),
            },
            Err(_) => inner.note_evidence_mutated(),
        }
    }
    let value = imported?;
    {
        let mut metrics = inner
            .metrics
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        metrics.record_import();
    }
    inner.persist_metrics_state();
    emit_evidence_event(
        inner,
        request,
        "evidence.imported",
        "evidence archive imported as untrusted evidence",
        json!({
            "run_id": value.get("run_id"),
            "original_run_id": value.get("original_run_id"),
            "export_id": value.get("export_id"),
            "trust": "imported",
        }),
    )?;
    let run_id = value
        .get("run_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(inner.success_envelope("evidence.import", request, run_id, value))
}

/// True when `path` (which may not exist yet) lies inside the daemon's evidence root.
fn inside_evidence_root(inner: &DaemonInner, path: &Path) -> bool {
    let Ok(root) = std::fs::canonicalize(&inner.roots.evidence_root) else {
        return false;
    };
    let resolved = match std::fs::canonicalize(path) {
        Ok(resolved) => resolved,
        Err(_) => match path
            .parent()
            .map(std::fs::canonicalize)
            .zip(path.file_name())
        {
            Some((Ok(parent), name)) => parent.join(name),
            _ => return false,
        },
    };
    resolved.starts_with(&root)
}

/// Run a single-file evidence write and apply its byte delta; a failure leaves the effect
/// unknown, so the inventory is marked dirty.
fn track_evidence_file<T>(
    inner: &DaemonInner,
    path: &Path,
    op: impl FnOnce() -> Result<T, StageError>,
) -> Result<T, StageError> {
    let before = DaemonInner::evidence_file_len(path);
    match op() {
        Ok(value) => {
            inner.note_file_changed(path, before);
            Ok(value)
        }
        Err(error) => {
            inner.note_evidence_mutated();
            Err(error)
        }
    }
}
