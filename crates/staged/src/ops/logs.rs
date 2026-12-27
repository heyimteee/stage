use super::*;

pub(crate) fn handle_metrics(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    // Only `deep` pays for a full evidence rescan; otherwise the daemon-maintained inventory
    // plus the uncached structural check answer.
    if request
        .params
        .get("deep")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        inner.rescan_evidence_inventory_logged(false);
    }
    let snapshot = inner.metrics_snapshot()?;
    Ok(inner.success_envelope("daemon.metrics", request, None, snapshot))
}

pub(crate) fn handle_logs_tail(
    inner: &Arc<DaemonInner>,
    request: &RpcRequest,
) -> Result<ErrorEnvelope, StageError> {
    if request
        .params
        .get("follow")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(request_error(
            ErrorCode::RequestInvalid,
            "logs --follow is not implemented; use `stage events --follow` for live events",
        ));
    }
    let component = request
        .params
        .get("component")
        .and_then(Value::as_str)
        .unwrap_or(api::DEFAULT_LOG_COMPONENT);
    let limit = request
        .params
        .get("limit")
        .and_then(Value::as_u64)
        .map(|value| value as usize)
        .unwrap_or(50)
        .max(1)
        .min(inner.config.limits.max_page_size.max(1));
    if component == "daemon" {
        let lines = inner.daemon_log.tail(limit)?;
        return Ok(inner.success_envelope(
            "logs.tail",
            request,
            None,
            json!({
                "component": "daemon",
                "lines": lines,
                "count": lines.len(),
                "redacted": true,
            }),
        ));
    }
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
    let test_filter = request
        .params
        .get("test")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let page = inner.events.read_after(
        None,
        &filter,
        Some(limit),
        inner.config.limits.max_page_size.max(1),
    )?;
    let lines: Vec<Value> = page
        .events
        .iter()
        .filter(|event| {
            test_filter
                .as_deref()
                .map(|test| event.test.as_deref() == Some(test))
                .unwrap_or(true)
        })
        .map(|event| {
            json!({
                "seq": event.seq,
                "timestamp": stage_core::evidence_v2::format_timestamp(event.ts_unix),
                "ts_unix": event.ts_unix,
                "type": event.event_type,
                "category": event.category,
                "stage": event.stage,
                "run_id": event.run_id,
                "test": event.test,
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
            "component": "run",
            "lines": lines,
            "count": lines.len(),
            "next_seq": page.next_seq,
            "retained_from_seq": page.retained_from_seq,
        }),
    ))
}
