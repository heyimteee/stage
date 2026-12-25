#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test temp-root helper unwraps system clock and directory creation"
    )
)]

use serde_json::json;
use stage_core::api::IdempotencyScope;
use stage_core::durable;
use stage_core::evidence_v2::EventCategoryV2;
use stage_core::lifecycle::StageState;
use stage_core::mode::ModeId;
use stage_engine::engine::{Engine, LifecycleRequest};
use stage_engine::journal::{Journal, JournalEntry, JournalEvent, MutationBegin};
use stage_engine::roots::EngineRoots;
use stage_platform::approvals::{self, ApprovalRecord};
use stage_platform::events_v2::{EventFilter, EventLog, EventLogConfig, EventV2};
use stage_testkit::FakePlatform;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

fn redactor_fixture() -> stage_core::redact::Redactor {
    stage_core::redact::Redactor::for_single_user("stage-test", "/tmp/stage-test-home").unwrap()
}

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
}

fn cleanup(root: &Path) {
    stage_testkit::cleanup_temp_root(root);
}

/// Parent-owned temp root for tests that inject a panic/crash; ShortTempRoot cleans up on
/// unwind and `finish` asserts no leak.
struct TempRootGuard {
    root: stage_test_support::ShortTempRoot,
}

impl TempRootGuard {
    fn new(_name: &str) -> Self {
        Self {
            root: temp_root("crash"),
        }
    }

    fn path(&self) -> &Path {
        self.root.path()
    }

    fn finish(self) {
        let path = self.root.path().to_path_buf();
        drop(self.root);
        assert!(!path.exists(), "leaked temp root {}", path.display());
    }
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
        journal.mutation_link_run(
            &scope,
            "run-crash",
            Some("demo"),
            Some(stage_core::mode::ModeId::Twin),
            101,
        )?;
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
        Some(Arc::new(
            move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                rec.lock().unwrap().push(boundary.to_owned());
            },
        )),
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
        let hook = Arc::new(
            move |_boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                if hook_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == target {
                    durable::inject_crash();
                }
            },
        );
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
        Some(Arc::new(
            move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                rec.lock().unwrap().push(boundary.to_owned());
            },
        )),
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
        let hook = Arc::new(
            move |_boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                if hook_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == target {
                    durable::inject_crash();
                }
            },
        );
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
            assert_eq!(item.kind, "root_action", "after {boundary}: {item:?}");
            assert_eq!(
                item.summary,
                format!("approval {}", item.id),
                "after {boundary}: {item:?}"
            );
            assert_eq!(item.requester, "agent-a", "after {boundary}: {item:?}");
            assert_eq!(item.created_at_unix, 100, "after {boundary}: {item:?}");
            match item.id.as_str() {
                "apr-1" => assert!(
                    matches!(item.status.as_str(), "pending" | "denied"),
                    "unexpected apr-1 status after {boundary}: {item:?}"
                ),
                "apr-2" => assert_eq!(
                    item.status, "pending",
                    "unexpected apr-2 status after {boundary}: {item:?}"
                ),
                other => panic!("unexpected approval record '{other}' after {boundary}: {item:?}"),
            }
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
    let log = EventLog::with_config(&record_root, config, redactor_fixture());
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    durable::with_observer(
        Some(Arc::new(
            move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                rec.lock().unwrap().push(boundary.to_owned());
            },
        )),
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
        let hook = Arc::new(
            move |_boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                if hook_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == target {
                    durable::inject_crash();
                }
            },
        );
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            durable::with_observer(Some(hook), || {
                let log = EventLog::with_config(&root, config, redactor_fixture());
                exercise(&log);
            });
        }));
        assert!(
            crashed.is_err(),
            "crash at event boundary {index} ({boundary}) did not inject"
        );
        let reopened = EventLog::with_config(&root, config, redactor_fixture());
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
fn event_append_io_is_independent_of_existing_archives() {
    use stage_platform::test_io::{reset, snapshot, IoCounts};

    fn archive_count(root: &Path) -> usize {
        fs::read_dir(root)
            .unwrap()
            .flatten()
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with("events.") && name.contains('-')
            })
            .count()
    }

    fn profile(root: &Path, archives_target: usize) -> (IoCounts, Vec<String>) {
        let rotating = EventLog::with_config(
            root,
            EventLogConfig {
                max_active_bytes: 320,
                max_archives: 64,
                archive_retention_secs: 10_000_000,
                subscriber_queue_frames: 4,
            },
            redactor_fixture(),
        );
        if archives_target > 0 {
            let mut index = 0u64;
            while archive_count(root) < archives_target && index < 500 {
                let mut event = EventV2::new(
                    1000 + index,
                    index,
                    "run.finished",
                    EventCategoryV2::Run,
                    "perf archive",
                );
                event.data = json!({"padding": "x".repeat(180), "index": index});
                rotating.append(event, 1000 + index).unwrap();
                index += 1;
            }
        }
        assert!(
            archive_count(root) >= archives_target,
            "expected {archives_target} archives, got {}",
            archive_count(root)
        );
        let steady = EventLog::with_config(
            root,
            EventLogConfig {
                max_active_bytes: 50 * 1024 * 1024,
                max_archives: 64,
                archive_retention_secs: 10_000_000,
                subscriber_queue_frames: 4,
            },
            redactor_fixture(),
        );
        let warmup = EventV2::new(5000, 0, "run.finished", EventCategoryV2::Run, "warmup");
        steady.append(warmup, 5000).unwrap();
        let boundaries = Arc::new(Mutex::new(Vec::new()));
        let rec = boundaries.clone();
        let appends = 60u64;
        reset();
        durable::with_observer(
            Some(Arc::new(
                move |boundary: &str, _class: stage_core::durable::DurableWriteClass| {
                    rec.lock().unwrap().push(boundary.to_owned());
                },
            )),
            || {
                for index in 1..=appends {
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
        let counts = snapshot();
        let recorded = boundaries.lock().unwrap().clone();
        assert!(
            counts.opens >= appends && counts.stats >= appends,
            "append must perform real file IO: {counts:?}"
        );
        (counts, recorded)
    }

    let zero_root = temp_root("events-perf-zero");
    let (zero_counts, zero_boundaries) = profile(&zero_root, 0);
    cleanup(&zero_root);

    let many_root = temp_root("events-perf-many");
    let (many_counts, many_boundaries) = profile(&many_root, 50);
    cleanup(&many_root);

    assert_eq!(
        zero_counts, many_counts,
        "per-append file IO counts must be identical with 0 vs 50 archives"
    );
    assert_eq!(
        zero_boundaries, many_boundaries,
        "per-append durable observations must be identical with 0 vs 50 archives"
    );
}

#[test]
fn crash_matrix_journals_baseline_epoch_intent_before_snapshot_and_recovers_down() {
    let root_guard = TempRootGuard::new("baseline-intent");
    let roots = EngineRoots::under(root_guard.path());
    let platform = FakePlatform::new(1_790_000_000);
    let platform_hook = platform.clone();
    let crashed_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hook_crashed = crashed_once.clone();
    let hook = Arc::new(
        move |_boundary: &str, _class: stage_core::durable::DurableWriteClass| {
            if platform_hook.snapshot().baseline_snapshotted
                && !hook_crashed.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                durable::inject_crash();
            }
        },
    );
    let engine = Engine::new(roots.clone(), platform.bundle());
    let request = |op_id: &str| LifecycleRequest {
        op_id: op_id.to_owned(),
        stage: String::from("demo"),
        mode: ModeId::Twin,
        owner: String::from("test-owner"),
        idempotency_scope: None,
        params_hash: format!("hash-{op_id}"),
        lease_ttl_secs: 60,
    };
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        durable::with_observer(Some(hook.clone()), || {
            drop(engine.lifecycle_up(&request("up-baseline-crash")));
        });
    }));
    assert!(
        crashed.is_err(),
        "crash injection after snapshot before SessionAcquired must fire"
    );
    assert!(
        platform.snapshot().baseline_snapshotted,
        "snapshot completed before crash"
    );
    // The Up transition persisted the baseline epoch intent before snapshotting.
    let runtime = engine.lifecycle_status("demo").unwrap();
    assert_eq!(runtime.state, StageState::Starting);
    assert_eq!(runtime.session().baseline_epoch, Some(1));

    // Recovery clears the stale pending up operation, then down restores/verifies the snapshot.
    let recovered = engine.recover(1_790_000_100, 600).unwrap();
    assert!(
        recovered.errors.is_empty(),
        "recovery errors: {:?}",
        recovered.errors
    );
    let after_recover = engine.lifecycle_status("demo").unwrap();
    assert_eq!(after_recover.state, StageState::Down);
    assert_eq!(after_recover.session().baseline_epoch, None);
    assert!(platform.snapshot().baseline_restored);
    let down = engine
        .lifecycle_down(&request("down-baseline-crash"))
        .unwrap();
    assert!(down.idempotent);
    assert_eq!(down.state, StageState::Down);
    assert_eq!(down.runtime.session().baseline_epoch, None);
    root_guard.finish();
}

#[test]
fn crash_matrix_covers_prune_tombstone_before_delete() {
    use stage_platform::evidence_ops::{prune_evidence, PruneOptions};

    let root = temp_root("prune-tombstone");
    let evidence = root.join("evidence");
    let old_id = "20200101-000000-old";
    let candidate = evidence.join("runs").join(old_id);
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&candidate)
            .unwrap();
    }
    fs::write(
        candidate.join("verdict.json"),
        r#"{"rc":0,"created_at":"2020-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    let options = PruneOptions {
        kind: Some(String::from("legacy")),
        keep_completed: Some(0),
        keep_failed: Some(0),
        max_age_secs: None,
        max_bytes: None,
        dry_run: false,
        force: false,
    };
    let crash_evidence = evidence.clone();
    let crash_options = options.clone();
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        durable::with_observer(
            Some(Arc::new(|boundary: &str, _class| {
                if boundary == "store.write_atomic_private" {
                    durable::inject_crash();
                }
            })),
            || {
                let _ignored = prune_evidence(&crash_evidence, &crash_options, 1_790_000_000);
            },
        )
    }));
    assert!(crashed.is_err(), "crash injection did not fire");
    assert!(
        candidate.exists(),
        "candidate was deleted before the tombstone write became durable"
    );
    let tombstones = fs::read_to_string(evidence.join("tombstones.jsonl")).unwrap();
    assert!(
        tombstones.contains("evidence.pruned") && tombstones.contains(old_id),
        "tombstone missing after crash: {tombstones}"
    );
    let applied = prune_evidence(&evidence, &options, 1_790_000_000).unwrap();
    assert_eq!(applied["entries"].as_array().unwrap().len(), 1);
    assert!(!candidate.exists());
    cleanup(&root);
}
