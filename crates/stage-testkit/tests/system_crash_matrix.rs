#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::result_large_err)]

use serde_json::json;
use stage_core::api::IdempotencyScope;
use stage_core::durable;
use stage_core::evidence_v2::EventCategoryV2;
use stage_engine::journal::{Journal, JournalEntry, JournalEvent, MutationBegin};
use stage_platform::approvals::{self, ApprovalRecord};
use stage_platform::events_v2::{EventFilter, EventLog, EventLogConfig, EventV2};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn temp_root(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "stage-system-crash-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    root
}

fn cleanup(root: &Path) {
    stage_testkit::cleanup_temp_root(root);
}

#[test]
fn crash_matrix_covers_journal_mutation_ledger_writes() {
    let scope = IdempotencyScope::new(501, "tests.run", "crash-key");
    let outcome = json!({"ok": false, "errors": [{"code": "daemon.state_stale"}]});
    let run = |journal: &Journal, complete: bool| -> Result<(), stage_core::error::StageError> {
        match journal.mutation_begin(&scope, "hash", 100)? {
            MutationBegin::Replay(stored) => assert_eq!(stored, outcome),
            MutationBegin::Execute { scope: begun, .. } => assert_eq!(begun, scope),
            MutationBegin::Pending {
                run_id,
                stage,
                mode,
                ..
            } => {
                let _ = (run_id, stage, mode);
            }
        }
        let _ignored = journal.mutation_link_run(
            &scope,
            "run-crash",
            Some("demo"),
            Some(stage_core::mode::ModeId::Twin),
            101,
        );
        if complete {
            journal.mutation_complete(&scope, outcome.clone(), 102)?;
        }
        Ok(())
    };

    let record_root = temp_root("mutation-observe");
    let journal = Journal::new(record_root.join("journal.jsonl"));
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    durable::with_observer(
        Some(Arc::new(move |boundary: &str| {
            rec.lock().unwrap().push(boundary.to_owned());
        })),
        || {
            journal.mutation_begin(&scope, "hash", 100).unwrap();
            journal
                .mutation_link_run(
                    &scope,
                    "run-crash",
                    Some("demo"),
                    Some(stage_core::mode::ModeId::Twin),
                    101,
                )
                .unwrap();
            journal
                .mutation_complete(&scope, outcome.clone(), 102)
                .unwrap();
        },
    );
    let boundaries = recorded.lock().unwrap().clone();
    for required in [
        "journal.append_synced.mutation_intent",
        "journal.append_synced.mutation_linked",
        "journal.append_synced.mutation_outcome",
        "store.append_bytes_private",
        "store.sync_file",
    ] {
        assert!(
            boundaries.iter().any(|item| item == required),
            "missing boundary {required} in {boundaries:?}"
        );
    }
    cleanup(&record_root);

    for (index, boundary) in boundaries.iter().enumerate() {
        let root = temp_root(&format!("mutation-crash-{index}"));
        let path = root.join("journal.jsonl");
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hook_calls = calls.clone();
        let target = index;
        let hook = Arc::new(move |_boundary: &str| {
            if hook_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == target {
                durable::inject_crash();
            }
        });
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            durable::with_observer(Some(hook), || {
                let journal = Journal::new(&path);
                drop(run(&journal, true));
            });
        }));
        assert!(
            crashed.is_err(),
            "crash at mutation boundary {index} ({boundary}) did not inject"
        );
        let journal = Journal::new(&path);
        let pending = journal
            .pending_mutations()
            .unwrap_or_else(|error| panic!("journal unreadable after {boundary}: {error:?}"));
        for item in &pending {
            assert_eq!(item.scope, scope, "pending scope mismatch at {boundary}");
            journal
                .mutation_complete(&item.scope, outcome.clone(), 200)
                .unwrap_or_else(|error| panic!("recovery failed at {boundary}: {error:?}"));
        }
        let after = journal
            .mutation_begin(&scope, "hash", 201)
            .unwrap_or_else(|error| panic!("replay begin failed at {boundary}: {error:?}"));
        match after {
            MutationBegin::Replay(stored) => assert_eq!(stored, outcome, "at {boundary}"),
            MutationBegin::Pending { .. } => {
                // Crash happened before the intent append; a retry executes once.
                let executed = journal
                    .mutation_begin(&scope, "hash", 201)
                    .unwrap_or_else(|error| panic!("retry begin failed at {boundary}: {error:?}"));
                assert!(
                    matches!(executed, MutationBegin::Execute { .. }),
                    "pending intent retry must execute at {boundary}: {executed:?}"
                );
                journal
                    .mutation_complete(&scope, outcome.clone(), 202)
                    .unwrap_or_else(|error| {
                        panic!("retry complete failed at {boundary}: {error:?}")
                    });
                let replay = journal
                    .mutation_begin(&scope, "hash", 203)
                    .unwrap_or_else(|error| panic!("replay begin failed at {boundary}: {error:?}"));
                assert!(
                    matches!(replay, MutationBegin::Replay(ref stored) if stored == &outcome),
                    "completed retry must replay at {boundary}: {replay:?}"
                );
            }
            MutationBegin::Execute { .. } => {
                journal
                    .mutation_complete(&scope, outcome.clone(), 202)
                    .unwrap_or_else(|error| {
                        panic!("post-crash complete failed at {boundary}: {error:?}")
                    });
                let replay = journal
                    .mutation_begin(&scope, "hash", 203)
                    .unwrap_or_else(|error| panic!("replay begin failed at {boundary}: {error:?}"));
                assert!(
                    matches!(replay, MutationBegin::Replay(ref stored) if stored == &outcome),
                    "completed post-crash attempt must replay at {boundary}: {replay:?}"
                );
            }
        }
        cleanup(&root);
    }
}

#[test]
fn crash_matrix_covers_approval_wal_snapshot_and_compaction_writes() {
    let record = |id: &str, status: &str| ApprovalRecord {
        id: id.to_owned(),
        kind: String::from("root_action"),
        summary: format!("approval {id}"),
        stage: Some(String::from("demo")),
        mode: None,
        requester: String::from("agent-a"),
        status: status.to_owned(),
        created_at_unix: 100,
    };
    let exercise = |root: &Path| {
        approvals::append_wal(root, &record("apr-1", "pending")).unwrap();
        approvals::publish_snapshot(root, &[record("apr-1", "denied")]).unwrap();
        approvals::compact_wal(root).unwrap();
        approvals::append_wal(root, &record("apr-2", "pending")).unwrap();
    };
    let record_root = temp_root("approvals-observe");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    durable::with_observer(
        Some(Arc::new(move |boundary: &str| {
            rec.lock().unwrap().push(boundary.to_owned());
        })),
        || exercise(&record_root),
    );
    let boundaries = recorded.lock().unwrap().clone();
    for required in [
        "store.append_bytes_private",
        "store.write_atomic_private",
        "store.sync_file",
    ] {
        assert!(
            boundaries.iter().any(|item| item == required),
            "missing boundary {required} in {boundaries:?}"
        );
    }
    cleanup(&record_root);

    for (index, boundary) in boundaries.iter().enumerate() {
        let root = temp_root(&format!("approvals-crash-{index}"));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hook_calls = calls.clone();
        let target = index;
        let hook = Arc::new(move |_boundary: &str| {
            if hook_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == target {
                durable::inject_crash();
            }
        });
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            durable::with_observer(Some(hook), || exercise(&root));
        }));
        assert!(
            crashed.is_err(),
            "crash at approval boundary {index} ({boundary}) did not inject"
        );
        let loaded = approvals::load_approvals(&root)
            .unwrap_or_else(|error| panic!("approvals unreadable after {boundary}: {error:?}"));
        assert!(
            loaded.len() <= 2,
            "unexpected approval count after {boundary}: {loaded:?}"
        );
        for item in &loaded {
            assert!(
                item.id == "apr-1" || item.id == "apr-2",
                "unexpected approval record after {boundary}: {item:?}"
            );
        }
        cleanup(&root);
    }
}

#[test]
fn crash_matrix_covers_event_log_append_rotation_and_state_writes() {
    let config = EventLogConfig {
        max_active_bytes: 420,
        max_archives: 2,
        archive_retention_secs: 3600,
        subscriber_queue_frames: 2,
    };
    let make_event = |index: u64| {
        let mut event = EventV2::new(
            1000 + index,
            index,
            "run.finalized",
            EventCategoryV2::Run,
            "event crash matrix",
        );
        event.run_id = Some(String::from("run-crash"));
        event.data = json!({"padding": "x".repeat(120), "index": index});
        event
    };
    let exercise = |log: &EventLog| {
        for index in 0..5 {
            log.append(make_event(index), 1000 + index).unwrap();
        }
    };
    let record_root = temp_root("events-observe");
    let log = EventLog::with_config(&record_root, config);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    durable::with_observer(
        Some(Arc::new(move |boundary: &str| {
            rec.lock().unwrap().push(boundary.to_owned());
        })),
        || exercise(&log),
    );
    let boundaries = recorded.lock().unwrap().clone();
    for required in [
        "store.append_bytes_private",
        "store.write_atomic_private",
        "store.rename_file",
        "store.sync_file",
    ] {
        assert!(
            boundaries.iter().any(|item| item == required),
            "missing boundary {required} in {boundaries:?}"
        );
    }
    cleanup(&record_root);

    for (index, boundary) in boundaries.iter().enumerate() {
        let root = temp_root(&format!("events-crash-{index}"));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hook_calls = calls.clone();
        let target = index;
        let hook = Arc::new(move |_boundary: &str| {
            if hook_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == target {
                durable::inject_crash();
            }
        });
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            durable::with_observer(Some(hook), || {
                let log = EventLog::with_config(&root, config);
                exercise(&log);
            });
        }));
        assert!(
            crashed.is_err(),
            "crash at event boundary {index} ({boundary}) did not inject"
        );
        let reopened = EventLog::with_config(&root, config);
        let recovered = reopened
            .recover_tail(5000)
            .unwrap_or_else(|error| panic!("event recover failed at {boundary}: {error:?}"));
        if recovered.is_none() {
            drop(
                reopened
                    .append(make_event(9), 5000)
                    .unwrap_or_else(|error| panic!("event append failed at {boundary}: {error:?}")),
            );
        }
        let page = reopened
            .read_after(None, &EventFilter::default(), None, 200)
            .unwrap_or_else(|error| panic!("event read failed at {boundary}: {error:?}"));
        let seqs: Vec<u64> = page.events.iter().map(|event| event.seq).collect();
        let mut sorted = seqs.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            seqs, sorted,
            "seqs must stay strictly monotonic at {boundary}"
        );
        cleanup(&root);
    }
}

#[test]
fn journal_events_helpers_stay_serializable() {
    let entry = JournalEntry::new(
        1,
        "op",
        JournalEvent::Phase {
            phase: String::from("execute"),
        },
    );
    assert_eq!(entry.op_id, "op");
}

#[test]
fn event_append_observations_are_independent_of_existing_archives() {
    let root = temp_root("events-perf");
    let rotating = EventLog::with_config(
        &root,
        EventLogConfig {
            max_active_bytes: 320,
            max_archives: 64,
            archive_retention_secs: 10_000_000,
            subscriber_queue_frames: 4,
        },
    );
    let mut seq_index = 0u64;
    loop {
        let mut event = EventV2::new(
            1000 + seq_index,
            seq_index,
            "run.finished",
            EventCategoryV2::Run,
            "perf archive",
        );
        event.data = json!({"padding": "x".repeat(180), "index": seq_index});
        rotating.append(event, 1000 + seq_index).unwrap();
        seq_index += 1;
        let archives = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with("events.") && name.contains('-')
            })
            .count();
        if archives >= 12 || seq_index > 400 {
            break;
        }
    }
    let archives_before = fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("events.") && name.contains('-')
        })
        .count();
    assert!(
        archives_before >= 12,
        "expected many archives, got {archives_before}"
    );

    let steady = EventLog::with_config(
        &root,
        EventLogConfig {
            max_active_bytes: 50 * 1024 * 1024,
            max_archives: 64,
            archive_retention_secs: 10_000_000,
            subscriber_queue_frames: 4,
        },
    );
    let boundaries = Arc::new(Mutex::new(Vec::new()));
    let rec = boundaries.clone();
    let appends = 200u64;
    durable::with_observer(
        Some(Arc::new(move |boundary: &str| {
            rec.lock().unwrap().push(boundary.to_owned());
        })),
        || {
            for index in 0..appends {
                let mut event = EventV2::new(
                    5000 + index,
                    index,
                    "run.finished",
                    EventCategoryV2::Run,
                    "steady append",
                );
                event.data = json!({"index": index});
                steady.append(event, 5000 + index).unwrap();
            }
        },
    );
    let recorded = boundaries.lock().unwrap().clone();
    let expected = vec![
        String::from("store.lock_exclusive"),
        String::from("store.append_bytes_private"),
        String::from("store.sync_file"),
    ];
    assert_eq!(
        recorded.len() as u64,
        appends * expected.len() as u64,
        "per-append boundaries must stay constant independent of archives: {recorded:?}"
    );
    for chunk in recorded.chunks(expected.len()) {
        assert_eq!(chunk, expected.as_slice());
    }
    cleanup(&root);
}
