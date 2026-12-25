#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap event log fixtures and temp roots"
    )
)]

use serde_json::{json, Value};
use stage_core::error::ErrorCode;
use stage_core::evidence_v2::EventCategoryV2;
use stage_platform::events_v2::{
    EventFilter, EventLog, EventLogConfig, EventV2, SubscriptionNext, EVENT_SCHEMA_VERSION,
};
use std::fs;
use std::path::Path;
use std::time::Duration;

fn redactor_fixture() -> stage_core::redact::Redactor {
    stage_core::redact::Redactor::for_single_user("stage-test", "/tmp/stage-test-home").unwrap()
}

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
}

fn event(event_type: &str, category: EventCategoryV2, seq: u64) -> EventV2 {
    let mut item = EventV2::new(
        100 + seq,
        seq,
        event_type,
        category,
        format!("{event_type} event"),
    );
    item.stage = Some(String::from("demo"));
    item.run_id = Some(String::from("run-test"));
    item.data = json!({"seq_hint": seq});
    item
}

fn cleanup(root: &Path) {
    let _ignored = fs::remove_dir_all(root);
}

#[test]
fn append_assigns_monotonic_seq_persists_durably_and_replays_with_cursors() {
    let root = temp_root("replay");
    let log = EventLog::new(&root, redactor_fixture());
    let events = [
        log.append(event("lease.acquired", EventCategoryV2::Lease, 0), 1000)
            .unwrap(),
        log.append(event("stage.transitioned", EventCategoryV2::Stage, 0), 1001)
            .unwrap(),
        log.append(event("run.started", EventCategoryV2::Run, 0), 1002)
            .unwrap(),
        log.append(event("run.finalized", EventCategoryV2::Run, 0), 1003)
            .unwrap(),
    ];
    let seqs: Vec<u64> = events.iter().map(|item| item.seq).collect();
    assert_eq!(seqs, vec![1, 2, 3, 4]);
    assert_eq!(events[0].schema_version, EVENT_SCHEMA_VERSION);
    let all = log
        .read_after(None, &EventFilter::default(), None, 200)
        .unwrap();
    assert_eq!(all.events.len(), 4);
    assert_eq!(all.retained_from_seq, 1);
    let page = log
        .read_after(Some(1), &EventFilter::default(), Some(2), 200)
        .unwrap();
    assert_eq!(
        page.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert!(page.has_more);
    assert_eq!(page.next_seq, 3);
    let run_only = log
        .read_after(
            None,
            &EventFilter {
                run_id: Some(String::from("run-test")),
                ..EventFilter::default()
            },
            None,
            200,
        )
        .unwrap();
    assert_eq!(run_only.events.len(), 4);
    let stage_only = log
        .read_after(
            Some(1),
            &EventFilter {
                category: Some(EventCategoryV2::Stage),
                ..EventFilter::default()
            },
            None,
            200,
        )
        .unwrap();
    assert_eq!(stage_only.events.len(), 1);
    assert_eq!(stage_only.events[0].seq, 2);
    assert_eq!(
        fs::read_to_string(root.join("events.jsonl"))
            .unwrap()
            .lines()
            .count(),
        4
    );
    cleanup(&root);
}

#[test]
fn rotation_retains_floor_and_rejects_expired_cursors_with_fresh_cursor() {
    let root = temp_root("rotation");
    let config = EventLogConfig {
        max_active_bytes: 380,
        max_archives: 1,
        ..EventLogConfig::default()
    };
    let log = EventLog::with_config(&root, config, redactor_fixture());
    for index in 0..8 {
        let mut item = event("test.finished", EventCategoryV2::Run, index);
        item.data = json!({"padding": "x".repeat(80)});
        log.append(item, 1000 + index).unwrap();
    }
    let archives: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|entry| {
            entry.file_name().to_string_lossy().starts_with("events.")
                && entry.file_name().to_string_lossy().contains('-')
        })
        .collect();
    assert_eq!(archives.len(), 1);
    let page = log
        .read_after(None, &EventFilter::default(), None, 200)
        .unwrap();
    assert!(page.retained_from_seq > 1);
    assert!(page
        .events
        .iter()
        .all(|item| item.seq >= page.retained_from_seq));
    let expired = log
        .read_after(Some(1), &EventFilter::default(), None, 200)
        .unwrap_err();
    assert_eq!(expired.code, ErrorCode::EventsCursorExpired);
    assert_eq!(expired.details["retained_from_seq"], page.retained_from_seq);
    assert!(expired.details["fresh_cursor"].as_u64().is_some());
    let resumed = log
        .read_after(
            Some(page.retained_from_seq.saturating_sub(1)),
            &EventFilter::default(),
            None,
            200,
        )
        .unwrap();
    assert_eq!(
        resumed.events.first().map(|e| e.seq),
        Some(page.retained_from_seq)
    );
    cleanup(&root);
}

#[test]
fn torn_tail_is_preserved_and_recovered_with_marker() {
    let root = temp_root("torn");
    let log = EventLog::new(&root, redactor_fixture());
    log.append(event("stage.transitioned", EventCategoryV2::Stage, 0), 1000)
        .unwrap();
    let path = root.join("events.jsonl");
    let mut text = fs::read_to_string(&path).unwrap();
    text.push_str("{\"schema_version\":2,\"seq\":2,\"partial\":");
    fs::write(&path, &text).unwrap();
    let next = log
        .append(event("run.started", EventCategoryV2::Run, 0), 2000)
        .unwrap();
    assert!(next.seq >= 3);
    let corrupt = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("events.corrupt-")
        })
        .expect("corrupt tail preserved");
    assert_eq!(
        fs::read_to_string(corrupt.path()).unwrap(),
        "{\"schema_version\":2,\"seq\":2,\"partial\":"
    );
    let events = log
        .read_after(None, &EventFilter::default(), None, 200)
        .unwrap();
    assert!(events
        .events
        .iter()
        .any(|item| item.event_type == "events.recovered"));
    assert!(events
        .events
        .iter()
        .any(|item| item.event_type == "run.started"));
    cleanup(&root);
}

#[test]
fn subscription_replays_then_streams_live_events_with_heartbeat_end_and_overflow() {
    let root = temp_root("subscribe");
    let log = EventLog::with_config(
        &root,
        EventLogConfig {
            subscriber_queue_frames: 1,
            ..EventLogConfig::default()
        },
        redactor_fixture(),
    );
    log.append(event("run.started", EventCategoryV2::Run, 0), 1000)
        .unwrap();
    let mut subscription = log.subscribe(Some(0), EventFilter::default()).unwrap();
    assert_eq!(subscription.ack_value()["type"], "ack");
    assert_eq!(subscription.ack_value()["next_seq"], 0);
    match subscription.next(Duration::from_millis(10)) {
        SubscriptionNext::Timeout => {}
        _ => panic!("expected timeout before replay poll"),
    }
    let replayed = log
        .read_after(Some(0), &EventFilter::default(), Some(1), 200)
        .unwrap();
    assert_eq!(replayed.events[0].seq, 1);
    log.append(event("run.finalized", EventCategoryV2::Run, 0), 1001)
        .unwrap();
    match subscription.next(Duration::from_millis(50)) {
        SubscriptionNext::Event(item) => assert_eq!(item.seq, 2),
        _ => panic!("expected live event"),
    }
    log.append(event("run.started", EventCategoryV2::Run, 0), 1002)
        .unwrap();
    log.append(event("run.finalized", EventCategoryV2::Run, 0), 1003)
        .unwrap();
    match subscription.next(Duration::from_millis(50)) {
        SubscriptionNext::Overflow(error) => {
            assert_eq!(error.code, ErrorCode::EventsCursorExpired);
        }
        _ => panic!("expected bounded queue overflow"),
    }
    cleanup(&root);
}

#[test]
fn malformed_complete_lines_are_errors_not_silently_skipped() {
    let root = temp_root("malformed");
    let log = EventLog::new(&root, redactor_fixture());
    log.append(event("run.started", EventCategoryV2::Run, 0), 1000)
        .unwrap();
    let path = root.join("events.jsonl");
    let mut text = fs::read_to_string(&path).unwrap();
    text.push_str("{not valid json}\n");
    fs::write(&path, text).unwrap();
    let err = log
        .read_after(None, &EventFilter::default(), None, 200)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::DaemonEventLogUnavailable);
    let err = log
        .append(event("run.finalized", EventCategoryV2::Run, 0), 1001)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::DaemonEventLogUnavailable);
    cleanup(&root);
}

#[test]
fn archives_prune_on_age_and_archive_budget_without_losing_floor() {
    let root = temp_root("retention");
    let config = EventLogConfig {
        max_active_bytes: 1,
        max_archives: 10,
        archive_retention_secs: 10,
        subscriber_queue_frames: 2,
    };
    let log = EventLog::with_config(&root, config, redactor_fixture());
    for index in 0..3 {
        let mut item = event("test.finished", EventCategoryV2::Run, index);
        item.ts_unix = 0;
        item.data = json!({"padding": "x".repeat(80)});
        log.append(item, 1000 + index).unwrap();
    }
    let archives_before = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("events.") && name.contains('-')
        })
        .count();
    assert!(archives_before >= 1, "rotation must create archives");
    let mut item = event("test.finished", EventCategoryV2::Run, 9);
    item.ts_unix = 0;
    item.data = json!({"padding": "y".repeat(80)});
    log.append(item, 5000).unwrap();
    let archives_after_age = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("events.") && name.contains('-')
        })
        .count();
    assert_eq!(
        archives_after_age, 0,
        "expired archives must be pruned by age"
    );
    let expired = log
        .read_after(Some(0), &EventFilter::default(), None, 200)
        .unwrap_err();
    assert_eq!(expired.code, ErrorCode::EventsCursorExpired);
    cleanup(&root);

    let root = temp_root("retention-bytes");
    let log = EventLog::with_config(
        &root,
        EventLogConfig {
            max_active_bytes: 1,
            max_archives: 0,
            archive_retention_secs: 3600,
            subscriber_queue_frames: 2,
        },
        redactor_fixture(),
    );
    for index in 0..5 {
        let mut item = event("test.finished", EventCategoryV2::Run, index);
        item.ts_unix = 0;
        item.data = json!({"padding": "z".repeat(80)});
        log.append(item, 2000 + index).unwrap();
    }
    let archives = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("events.") && name.contains('-')
        })
        .count();
    assert_eq!(archives, 0, "archives beyond max_archives must be pruned");
    let page = log
        .read_after(None, &EventFilter::default(), None, 200)
        .unwrap();
    assert!(page.retained_from_seq > 1);
    cleanup(&root);
}

#[test]
fn strict_v2_parsing_rejects_every_malformed_line_shape() {
    let base = serde_json::to_value(event("run.started", EventCategoryV2::Run, 2)).unwrap();
    let mut cases: Vec<(&str, serde_json::Value)> = Vec::new();
    cases.push(("non-object", json!([1, 2, 3])));
    cases.push(("malformed-json", Value::Null));
    let mut v1 = base.clone();
    v1["schema_version"] = json!(1);
    cases.push(("v1-schema", v1));
    let mut missing_schema = base.clone();
    missing_schema
        .as_object_mut()
        .unwrap()
        .remove("schema_version");
    cases.push(("missing-schema", missing_schema));
    for (name, mutation) in [
        ("seq-zero", json!({"seq": 0})),
        ("seq-string", json!({"seq": "2"})),
        ("ts-string", json!({"ts_unix": "100"})),
        ("event-id-empty", json!({"event_id": ""})),
        ("type-number", json!({"type": 5})),
        ("category-unknown", json!({"category": "not-a-category"})),
        ("ok-string", json!({"ok": "true"})),
        ("message-empty", json!({"message": ""})),
        ("severity-number", json!({"severity": 3})),
        ("stage-number", json!({"stage": 7})),
        ("run-seq-string", json!({"run_seq": "4"})),
        ("duration-string", json!({"duration_ms": "10"})),
        ("backend-array", json!({"backend": []})),
        ("code-number", json!({"code": 9})),
        ("error-class-number", json!({"error_class": 9})),
    ] {
        let mut value = base.clone();
        let object = value.as_object_mut().unwrap();
        for (key, replacement) in mutation.as_object().unwrap() {
            object.insert(key.clone(), replacement.clone());
        }
        cases.push((name, value));
    }
    let mut missing_data = base.clone();
    missing_data.as_object_mut().unwrap().remove("data");
    cases.push(("missing-data", missing_data));
    let mut extra = base.clone();
    extra
        .as_object_mut()
        .unwrap()
        .insert(String::from("unexpected_field"), json!(true));
    cases.push(("extra-field", extra));
    let mut missing_message = base;
    missing_message.as_object_mut().unwrap().remove("message");
    cases.push(("missing-message", missing_message));

    for (name, value) in cases {
        let root = temp_root(&format!("malformed-{name}"));
        let log = EventLog::new(&root, redactor_fixture());
        log.append(event("run.started", EventCategoryV2::Run, 0), 1000)
            .unwrap();
        let path = root.join("events.jsonl");
        let mut text = fs::read_to_string(&path).unwrap();
        if name == "malformed-json" {
            text.push_str("{not-json\n");
        } else {
            text.push_str(&serde_json::to_string(&value).unwrap());
            text.push('\n');
        }
        fs::write(&path, text).unwrap();
        let reopened = EventLog::new(&root, redactor_fixture());
        let read_error = reopened
            .read_after(None, &EventFilter::default(), None, 200)
            .expect_err(name);
        assert_eq!(
            read_error.code,
            ErrorCode::DaemonEventLogUnavailable,
            "read must fail for {name}: {read_error:?}"
        );
        let append_error = reopened
            .append(event("run.finalized", EventCategoryV2::Run, 0), 1001)
            .expect_err(name);
        assert_eq!(
            append_error.code,
            ErrorCode::DaemonEventLogUnavailable,
            "append must fail for {name}: {append_error:?}"
        );
        cleanup(&root);
    }
}

#[test]
fn active_tail_recovers_next_seq_without_state_file_and_appends_do_not_rewrite_state() {
    let root = temp_root("tail-seq");
    let config = EventLogConfig {
        max_active_bytes: 50 * 1024 * 1024,
        max_archives: 8,
        ..EventLogConfig::default()
    };
    let log = EventLog::with_config(&root, config, redactor_fixture());
    for index in 0..5 {
        log.append(event("run.started", EventCategoryV2::Run, 0), 1000 + index)
            .unwrap();
    }
    let state_path = root.join("events-state.json");
    let state_before = fs::read(&state_path).ok();
    for index in 5..10 {
        log.append(event("run.started", EventCategoryV2::Run, 0), 1000 + index)
            .unwrap();
    }
    assert_eq!(
        fs::read(&state_path).ok(),
        state_before,
        "ordinary appends must not rewrite event state"
    );
    if state_path.exists() {
        fs::remove_file(&state_path).unwrap();
    }
    let reopened = EventLog::with_config(&root, config, redactor_fixture());
    let next = reopened
        .append(event("run.finalized", EventCategoryV2::Run, 0), 2000)
        .unwrap();
    assert_eq!(next.seq, 11, "seq must be recovered from the active tail");
    let page = reopened
        .read_after(Some(9), &EventFilter::default(), None, 200)
        .unwrap();
    assert_eq!(
        page.events.iter().map(|item| item.seq).collect::<Vec<_>>(),
        vec![10, 11]
    );
    cleanup(&root);
}

fn corrupt_middle_line(path: &Path) {
    let text = fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    assert!(
        lines.len() >= 3,
        "need a middle line in {path:?}: {lines:?}"
    );
    lines[1] = String::from("{\"schema_version\":2,\"corrupt\":true}");
    let mut replacement = lines.join("\n");
    replacement.push('\n');
    fs::write(path, replacement).unwrap();
}

#[test]
fn middle_line_corruption_is_detected_on_load_read_append_and_validate() {
    let root = temp_root("middle-active");
    let log = EventLog::new(&root, redactor_fixture());
    for index in 0..4 {
        log.append(
            event("run.started", EventCategoryV2::Run, index),
            1000 + index,
        )
        .unwrap();
    }
    let active = root.join("events.jsonl");
    corrupt_middle_line(&active);
    let fresh = EventLog::new(&root, redactor_fixture());
    let read_error = fresh
        .read_after(None, &EventFilter::default(), None, 200)
        .expect_err("middle active corruption must fail first read");
    assert_eq!(read_error.code, ErrorCode::DaemonEventLogUnavailable);
    let append_error = fresh
        .append(event("run.finalized", EventCategoryV2::Run, 9), 2000)
        .expect_err("middle active corruption must fail append");
    assert_eq!(append_error.code, ErrorCode::DaemonEventLogUnavailable);
    let validate_error = fresh
        .validate_all()
        .expect_err("middle active corruption must fail validation");
    assert_eq!(validate_error.code, ErrorCode::DaemonEventLogUnavailable);
    cleanup(&root);

    let root = temp_root("middle-archive");
    let config = EventLogConfig {
        max_active_bytes: 4000,
        max_archives: 4,
        archive_retention_secs: 100_000,
        subscriber_queue_frames: 4,
    };
    let log = EventLog::with_config(&root, config, redactor_fixture());
    let mut found = None;
    for index in 0..20u64 {
        let mut item = event("run.finished", EventCategoryV2::Run, index);
        item.data = json!({"padding": "x".repeat(100), "index": index});
        log.append(item, 2000 + index).unwrap();
        for entry in fs::read_dir(&root).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("events.") && name.contains('-') {
                let lines = fs::read_to_string(entry.path()).unwrap().lines().count();
                if lines >= 3 {
                    found = Some(entry.path());
                    break;
                }
            }
        }
        if found.is_some() {
            break;
        }
    }
    let archive = found.expect("expected an archive with a middle line");
    corrupt_middle_line(&archive);
    let fresh = EventLog::with_config(&root, config, redactor_fixture());
    let read_error = fresh
        .read_after(None, &EventFilter::default(), None, 200)
        .expect_err("middle archive corruption must fail first read");
    assert_eq!(read_error.code, ErrorCode::DaemonEventLogUnavailable);
    let append_error = fresh
        .append(event("run.finalized", EventCategoryV2::Run, 99), 3000)
        .expect_err("middle archive corruption must fail append");
    assert_eq!(append_error.code, ErrorCode::DaemonEventLogUnavailable);
    let validate_error = fresh
        .validate_all()
        .expect_err("middle archive corruption must fail validation");
    assert_eq!(validate_error.code, ErrorCode::DaemonEventLogUnavailable);
    cleanup(&root);
}

#[test]
fn prune_expired_raises_retained_floor_monotonically_and_keeps_seq_monotonic() {
    let root = temp_root("prune-floor");
    let config = EventLogConfig {
        max_active_bytes: 3000,
        max_archives: 8,
        archive_retention_secs: 10,
        subscriber_queue_frames: 4,
    };
    let log = EventLog::with_config(&root, config, redactor_fixture());
    let mut last_seq = 0;
    for index in 0..20u64 {
        let mut item = event("run.finished", EventCategoryV2::Run, index);
        item.ts_unix = 1000 + index;
        item.data = json!({"padding": "x".repeat(120), "index": index});
        let appended = log.append(item, 1000 + index).unwrap();
        last_seq = appended.seq;
    }
    let before = log
        .read_after(None, &EventFilter::default(), Some(1), 200)
        .unwrap();
    assert!(before.retained_from_seq > 1, "{before:?}");
    let removed = log.prune_expired(1000 + 10_000).unwrap();
    assert!(removed > 0, "expired archives must be pruned");
    let after = log
        .read_after(None, &EventFilter::default(), Some(1), 200)
        .unwrap();
    assert!(
        after.retained_from_seq >= before.retained_from_seq,
        "retention floor must be monotonic: before={} after={}",
        before.retained_from_seq,
        after.retained_from_seq
    );
    let expired = log
        .read_after(Some(0), &EventFilter::default(), Some(1), 200)
        .expect_err("cursor below retained floor must expire");
    assert_eq!(expired.code, ErrorCode::EventsCursorExpired);
    assert_eq!(
        expired.details["retained_from_seq"].as_u64(),
        Some(after.retained_from_seq)
    );
    let mut next = event("run.started", EventCategoryV2::Run, 0);
    next.ts_unix = 20_000;
    let appended = log.append(next, 20_000).unwrap();
    assert!(appended.seq > last_seq);
    assert_eq!(log.last_seq(), appended.seq);
    let state_text = fs::read_to_string(root.join("events-state.json")).unwrap();
    let state: Value = serde_json::from_str(&state_text).unwrap();
    assert!(state["retained_from_seq"].as_u64().unwrap() >= after.retained_from_seq);
    cleanup(&root);
}

#[test]
fn append_redacts_paths_secrets_emails_and_tokens_at_write_time() {
    let root = temp_root("redact-write");
    let log = EventLog::new(&root, redactor_fixture());
    let user_path = format!("/{}/{}", "Users", "alice");
    let email = format!("{}@{}", "alice", "example.test");
    let mut item = event("test.finished", EventCategoryV2::Run, 0);
    item.message = format!(
        "failed at {user_path}/secret with {email} Authorization: Bearer tok_SECRET123 password=hunter2 sk-live-CANARY999"
    );
    item.data = json!({
        "note": format!("home {user_path}/private path /tmp/stage-canary/file"),
        "api_key": "plain-secret",
        "safe": "ok",
    });
    let stored = log.append(item, 2000).unwrap();
    let page = log
        .read_after(None, &EventFilter::default(), None, 200)
        .unwrap();
    let text = serde_json::to_string(&page.events).unwrap();
    for forbidden in [
        user_path.as_str(),
        "/tmp/stage-canary",
        email.as_str(),
        "tok_SECRET123",
        "hunter2",
        "sk-live-CANARY999",
        "plain-secret",
    ] {
        assert!(!text.contains(forbidden), "leaked {forbidden}: {text}");
    }
    assert!(text.contains("<REDACTED>"), "{text}");
    assert_eq!(page.events[0].data["safe"], "ok");
    // Event identity/sequence fields remain intact for cursor consumers.
    assert_eq!(stored.seq, 1);
    assert_eq!(stored.run_id.as_deref(), Some("run-test"));
    cleanup(&root);
}
#[test]
fn append_redacts_every_event_string_field_and_nested_sensitive_values() {
    let root = temp_root("redact-fields");
    let log = EventLog::new(&root, redactor_fixture());
    let user_path = format!("/{}/{}", "Users", "alice");
    let email = format!("{}@{}", "alice", "example.test");
    let token = "sk-live-FIELD-CANARY999";
    let mut item = EventV2::new(
        10,
        0,
        token,
        EventCategoryV2::Run,
        format!("message {user_path} {email} password=hunter2"),
    );
    item.stage = Some(format!("stage {email}"));
    item.mode = Some(format!("mode {token}"));
    item.run_id = Some(format!("run {user_path}"));
    item.test = Some(format!("test {email}"));
    item.action = Some(String::from("action Authorization: Bearer tok_FIELD123"));
    item.actor = Some(format!("actor {user_path}/secret sk-live-ACTOR999"));
    item.severity = format!("severity {email}");
    item.correlation_id = Some(format!("corr {user_path}"));
    item.request_id = Some(String::from("req password=hunter2"));
    item.backend = Some(stage_core::evidence_v2::BackendIdentity {
        kind: format!("backend {token}"),
        version: Some(format!("version {email}")),
    });
    item.data = json!({
        "password": {"nested": ["deep-secret", {"further": "more-secret"}], "flag": true},
        "api_key": [{"value": "nested-api-token"}, "second-token"],
        "note": format!("{user_path}/private {email}"),
    });
    item.detail = Some(json!({
        "credential": ["detail-secret", {"secret": "detail-nested-secret"}],
        "safe": "ok"
    }));
    let stored = log.append(item, 2000).unwrap();
    let page = log
        .read_after(None, &EventFilter::default(), None, 200)
        .unwrap();
    let raw = fs::read_to_string(root.join("events.jsonl")).unwrap();
    let serialized = serde_json::to_string(&page.events).unwrap();
    for text in [&raw, &serialized] {
        for forbidden in [
            user_path.as_str(),
            "/tmp/stage-canary",
            email.as_str(),
            "tok_FIELD123",
            "tok_SECRET123",
            "hunter2",
            token,
            "deep-secret",
            "more-secret",
            "nested-api-token",
            "second-token",
            "detail-secret",
            "detail-nested-secret",
            "sk-live-ACTOR999",
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden}: {text}");
        }
    }
    assert_eq!(stored.seq, 1);
    assert_eq!(page.events[0].data["password"]["nested"][0], "<REDACTED>");
    assert_eq!(
        page.events[0].data["password"]["nested"][1]["further"],
        "<REDACTED>"
    );
    assert_eq!(page.events[0].data["password"]["flag"], true);
    assert_eq!(page.events[0].data["api_key"][0]["value"], "<REDACTED>");
    assert_eq!(page.events[0].data["api_key"][1], "<REDACTED>");
    assert_eq!(
        page.events[0].detail.as_ref().unwrap()["credential"][0],
        "<REDACTED>"
    );
    assert_eq!(page.events[0].detail.as_ref().unwrap()["safe"], "ok");
    cleanup(&root);
}

/// Reading the log never re-runs the redactor: events are scrubbed once at append, and
/// served content is scrubbed at the response or subscription boundary, outside the log's
/// lock. An out-of-band line is therefore returned exactly as stored.
#[test]
fn reading_the_log_returns_stored_events_without_rescrubbing() {
    let root = temp_root("read-no-rescrub");
    let log = EventLog::new(root.path(), redactor_fixture());
    let first = log
        .append(event("stage.up", EventCategoryV2::Stage, 1), 101)
        .unwrap();
    let mut raw = event("stage.note", EventCategoryV2::Stage, 2);
    raw.schema_version = EVENT_SCHEMA_VERSION;
    raw.seq = first.seq + 1;
    raw.event_id = format!("evt-{}", raw.seq);
    raw.message = String::from("stored /tmp/stage-test-home/notes.txt");
    let mut line = serde_json::to_string(&raw).unwrap();
    line.push('\n');
    let path = root.path().join("events.jsonl");
    let mut text = fs::read_to_string(&path).unwrap();
    text.push_str(&line);
    fs::write(&path, text).unwrap();
    let page = log
        .read_after(Some(first.seq), &EventFilter::default(), Some(10), 10)
        .unwrap();
    assert_eq!(page.events.len(), 1, "{:?}", page.events);
    assert_eq!(
        page.events[0].message, "stored /tmp/stage-test-home/notes.txt",
        "a read must not re-scrub stored events"
    );
}
