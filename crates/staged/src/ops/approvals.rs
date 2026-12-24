use super::*;

pub(crate) fn handle_approvals_list(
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

pub(crate) fn handle_approvals_request(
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
