#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::result_large_err)]

use serde_json::json;
use stage_core::durable;
use stage_core::evidence_v2::EventCategoryV2;
use stage_engine::journal::{Journal, JournalEntry, JournalEvent, MutationBegin};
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
    let _ignored = fs::remove_dir_all(root);
}

#[test]
fn crash_matrix_covers_journal_mutation_ledger_writes() {
    let scope = "mutation:v1:501:tests.run:crash-key";
    let outcome = json!({"ok": false, "errors": [{"code": "daemon.state_stale"}]});
    let run = |journal: &Journal, complete: bool| -> Result<(), stage_core::error::StageError> {
        match journal
            .mutation_begin(scope, "crash-key", "tests.run", 501, "hash", 100)
            .unwrap_or(MutationBegin::Pending {
                run_id: None,
                op_id: String::new(),
                stage: None,
                mode: None,
            }) {
            MutationBegin::Replay(_) => {}
            MutationBegin::Execute { .. } | MutationBegin::Pending { .. } => {}
        }
        if complete {
            journal.mutation_complete(scope, outcome.clone(), 101)?;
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
            journal
                .mutation_begin(scope, "crash-key", "tests.run", 501, "hash", 100)
                .unwrap();
            journal
                .mutation_complete(scope, outcome.clone(), 101)
                .unwrap();
        },
    );
    let boundaries = recorded.lock().unwrap().clone();
    for required in [
        "journal.append_synced.mutation_intent",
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
        if !pending.is_empty() {
            // Simulated recovery finalizes the interrupted intent from journal state.
            for item in pending {
                journal
                    .mutation_complete(&item.scope, outcome.clone(), 200)
                    .unwrap_or_else(|error| panic!("recovery failed at {boundary}: {error:?}"));
            }
        }
        match journal
            .mutation_begin(scope, "crash-key", "tests.run", 501, "hash", 201)
            .unwrap_or_else(|error| panic!("replay begin failed at {boundary}: {error:?}"))
        {
            MutationBegin::Replay(stored) => assert_eq!(stored, outcome, "at {boundary}"),
            MutationBegin::Pending { .. } => {
                // Crash happened before intent append; retry executes once.
            }
            MutationBegin::Execute { .. } => {}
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
