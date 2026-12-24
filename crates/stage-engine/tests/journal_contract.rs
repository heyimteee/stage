#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap journal fixtures and temp roots"
    )
)]

use stage_engine::journal::{Journal, JournalEntry, JournalEvent};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn safe_temp_base() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/private/tmp")
    } else {
        PathBuf::from("/tmp")
    }
}

fn temp_root(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = safe_temp_base().join(format!(
        "stage-journal-{name}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    root
}

fn entry(op_id: &str, phase: &str) -> JournalEntry {
    JournalEntry::new(
        100,
        op_id,
        JournalEvent::Phase {
            phase: phase.to_owned(),
        },
    )
}

fn cleanup(root: &Path) {
    let _ignored = fs::remove_dir_all(root);
}

#[test]
fn journal_reads_tolerate_torn_tail_and_append_repairs_it() {
    let root = temp_root("torn");
    let path = root.join("journal.jsonl");
    let journal = Journal::new(&path);
    journal.append(&entry("op-1", "one")).unwrap();
    let mut text = fs::read_to_string(&path).unwrap();
    text.push_str("{\"schema_version\":1,\"ts_unix\":100,\"op_id\":\"op-1\",\"kind\":\"pha");
    fs::write(&path, &text).unwrap();

    let first = journal.read_all().unwrap();
    let second = journal.read_all().unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first, second);
    assert_eq!(first[0].op_id, "op-1");

    journal.append(&entry("op-2", "two")).unwrap();
    let after = journal.read_all().unwrap();
    assert_eq!(after.len(), 2, "torn tail must be truncated before append");
    assert_eq!(after[1].op_id, "op-2");
    let repaired = fs::read_to_string(&path).unwrap();
    assert!(repaired.ends_with('\n'));
    assert_eq!(repaired.lines().count(), 2);
    for line in repaired.lines() {
        let _parsed: serde_json::Value = serde_json::from_str(line).unwrap();
    }
    cleanup(&root);
}

#[test]
fn journal_read_rejects_oversized_line() {
    let root = temp_root("oversized");
    let path = root.join("journal.jsonl");
    let mut text = String::from(
        "{\"schema_version\":1,\"ts_unix\":1,\"op_id\":\"op\",\"kind\":\"phase\",\"phase\":\"",
    );
    text.push_str(&"a".repeat(8 * 1024 * 1024));
    text.push_str("\"}\n");
    fs::write(&path, text).unwrap();
    let error = Journal::new(&path).read_all().unwrap_err();
    assert_eq!(error.code, stage_core::error::ErrorCode::HostIoError);
    assert!(error.message.contains("exceeds"), "{}", error.message);
    cleanup(&root);
}

#[test]
fn terminal_outcome_without_cleanup_verdict_is_a_schema_error() {
    let root = temp_root("missing-cleanup");
    let path = root.join("journal.jsonl");
    for suffix in ["\n", ""] {
        let line = format!(
            "{{\"schema_version\":1,\"ts_unix\":1,\"op_id\":\"op\",\"kind\":\"outcome_committed\",\"outcome\":{{}}}}{suffix}"
        );
        fs::write(&path, line).unwrap();
        let error = Journal::new(&path).read_all().unwrap_err();
        assert!(error.message.contains("cleanup"), "{}", error.message);
    }
    cleanup(&root);
}

fn scope(key: &str) -> stage_engine::journal::IdempotencyScope {
    stage_engine::journal::IdempotencyScope::new(0, "tests.run", key)
}

fn created(op_id: &str, run_id: &str, key: Option<&str>) -> JournalEntry {
    JournalEntry::new(
        100,
        op_id,
        JournalEvent::OpCreated {
            op_kind: String::from("stage.test"),
            stage: String::from("demo"),
            run_id: run_id.to_owned(),
            mode: stage_core::mode::ModeId::Twin,
            owner: String::from("tester"),
            params_hash: String::from("hash-1"),
            idempotency_scope: key
                .map(|key| stage_engine::journal::IdempotencyScope::new(0, "tests.run", key)),
        },
    )
}

fn transition(
    op_id: &str,
    from: stage_core::lifecycle::StageState,
    to: stage_core::lifecycle::StageState,
) -> JournalEntry {
    let mut runtime = stage_core::lifecycle::StageRuntime::new("demo", 100);
    runtime.state = from;
    let next = runtime
        .next(
            match (from, to) {
                (
                    stage_core::lifecycle::StageState::Idle,
                    stage_core::lifecycle::StageState::Starting,
                ) => stage_core::lifecycle::LifecycleEvent::Up,
                (
                    stage_core::lifecycle::StageState::Starting,
                    stage_core::lifecycle::StageState::Up,
                ) => stage_core::lifecycle::LifecycleEvent::SessionAcquired,
                _ => stage_core::lifecycle::LifecycleEvent::Up,
            },
            op_id,
            runtime.epoch,
            101,
        )
        .unwrap();
    JournalEntry::new(
        101,
        op_id,
        JournalEvent::Transition {
            from: next.state,
            to: next.state,
            event: stage_core::lifecycle::LifecycleEvent::Up,
            epoch: next.epoch,
            runtime: Some(next),
        },
    )
}

fn completed_op(
    op_id: &str,
    run_id: &str,
    key: &str,
    ts: u64,
    outcome: serde_json::Value,
) -> Vec<JournalEntry> {
    vec![
        created(op_id, run_id, Some(key)),
        transition(
            op_id,
            stage_core::lifecycle::StageState::Idle,
            stage_core::lifecycle::StageState::Starting,
        ),
        JournalEntry::new(
            ts,
            op_id,
            JournalEvent::OutcomeCommitted {
                outcome,
                cleanup: stage_engine::journal::CleanupVerdict::not_required(),
            },
        ),
        JournalEntry::new(
            ts + 1,
            op_id,
            JournalEvent::OpCompleted {
                status: String::from("completed"),
                error_code: None,
            },
        ),
    ]
}

#[test]
fn snapshot_compaction_bounds_journal_and_preserves_replay_and_idempotency() {
    use stage_engine::journal::{JournalLimits, JOURNAL_SNAPSHOT_SCHEMA_VERSION};
    let root = temp_root("compact");
    let path = root.join("journal.jsonl");
    let limits = JournalLimits {
        max_entries: 3,
        max_bytes: 128 * 1024,
        max_idempotency_records: 2,
        idempotency_ttl_secs: 1000,
    };
    let journal = Journal::with_limits(&path, limits);
    for (index, (op_id, key, ts)) in [
        ("op-1", "key-1", 100u64),
        ("op-2", "key-2", 200u64),
        ("op-3", "key-3", 300u64),
    ]
    .into_iter()
    .enumerate()
    {
        let mut entries = completed_op(
            op_id,
            &format!("run-{index}"),
            key,
            ts,
            serde_json::json!({"run_id": format!("run-{index}"), "ok": true}),
        );
        for entry in &mut entries {
            entry.ts_unix = if entry.ts_unix == 101 { ts + 1 } else { ts };
        }
        for entry in entries {
            journal.append_synced(&entry).unwrap();
        }
    }
    let snapshot = journal.snapshot().unwrap().expect("snapshot published");
    assert_eq!(snapshot.schema_version, JOURNAL_SNAPSHOT_SCHEMA_VERSION);
    assert!(snapshot.generation >= 2);
    assert_eq!(
        snapshot.idempotency.len(),
        2,
        "bounded idempotency ledger keeps newest keys"
    );
    assert!(!snapshot.idempotency.contains_key("key-1"));
    assert!(journal.read_all().unwrap().len() <= limits.max_entries);
    assert!(fs::metadata(&path).unwrap().len() <= limits.max_bytes);
    let record = journal
        .idempotency_record(&scope("key-2"))
        .unwrap()
        .expect("committed key retained");
    assert_eq!(record.committed.unwrap()["ok"], true);
    assert!(journal
        .idempotency_record(&scope("key-1"))
        .unwrap()
        .is_none());
    let records = journal.committed_idempotency_records().unwrap();
    assert_eq!(records.len(), 2);
    let runtime = journal
        .replay_stage("demo", 300)
        .unwrap()
        .expect("runtime retained");
    assert_eq!(runtime.epoch, 1);
    assert_eq!(journal.known_stages().unwrap(), vec![String::from("demo")]);
    assert!(journal.pending_operations().unwrap().is_empty());
    cleanup(&root);
}

#[test]
fn append_repairs_generation_when_snapshot_published_before_journal_rewrite() {
    use stage_engine::journal::JOURNAL_SNAPSHOT_SCHEMA_VERSION;
    let root = temp_root("generation-repair");
    let path = root.join("journal.jsonl");
    let journal = Journal::new(&path);
    for entry in completed_op(
        "op-1",
        "run-1",
        "key-1",
        100,
        serde_json::json!({"ok": true}),
    ) {
        journal.append_synced(&entry).unwrap();
    }
    journal.compact(200).unwrap();
    let snapshot = journal.snapshot().unwrap().unwrap();
    assert_eq!(snapshot.schema_version, JOURNAL_SNAPSHOT_SCHEMA_VERSION);
    // Simulate a crash after the snapshot publish and before the journal rewrite by
    // restoring the pre-generation journal with the snapshot already on disk.
    let stale = format!(
        "{}\n{}\n",
        serde_json::to_string(&created("op-1", "run-1", Some("key-1"))).unwrap(),
        serde_json::to_string(&JournalEntry::new(
            100,
            "op-1",
            JournalEvent::OpCompleted {
                status: String::from("completed"),
                error_code: None,
            }
        ))
        .unwrap()
    );
    fs::write(&path, stale).unwrap();
    assert!(journal
        .idempotency_record(&scope("key-1"))
        .unwrap()
        .is_some());
    assert!(journal.read_all().unwrap().is_empty());
    journal
        .append_synced(&JournalEntry::new(
            300,
            "op-2",
            JournalEvent::Phase {
                phase: String::from("workspace"),
            },
        ))
        .unwrap();
    let text = fs::read_to_string(&path).unwrap();
    let header: JournalEntry = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert!(matches!(
        header.event,
        JournalEvent::Header { generation } if generation == snapshot.generation
    ));
    assert_eq!(journal.read_all().unwrap().len(), 1);
    assert!(journal
        .idempotency_record(&scope("key-1"))
        .unwrap()
        .is_some());
    cleanup(&root);
}

#[test]
fn pending_operation_entries_survive_compaction_until_completed() {
    let root = temp_root("pending-compact");
    let path = root.join("journal.jsonl");
    let journal = Journal::with_limits(
        &path,
        stage_engine::journal::JournalLimits {
            max_entries: 2,
            max_bytes: 128 * 1024,
            max_idempotency_records: 4,
            idempotency_ttl_secs: 1000,
        },
    );
    for entry in completed_op(
        "op-done",
        "run-done",
        "key-done",
        100,
        serde_json::json!({"ok": true}),
    ) {
        journal.append_synced(&entry).unwrap();
    }
    journal
        .append_synced(&created("op-open", "run-open", Some("key-open")))
        .unwrap();
    journal
        .append_synced(&JournalEntry::new(
            200,
            "op-open",
            JournalEvent::Phase {
                phase: String::from("execute"),
            },
        ))
        .unwrap();
    let pending = journal.pending_operations().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].op_id, "op-open");
    assert_eq!(pending[0].last_phase, "execute");
    assert!(journal
        .idempotency_record(&scope("key-open"))
        .unwrap()
        .is_some());
    let open_entries: Vec<String> = journal
        .read_all()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.op_id == "op-open")
        .map(|entry| entry.op_id)
        .collect();
    assert_eq!(open_entries.len(), 2, "pending op entries retained");
    cleanup(&root);
}

#[test]
fn journal_backed_mutation_ledger_is_keyed_persistent_and_replayable() {
    use stage_engine::journal::{JournalEvent, MutationBegin};
    let root = temp_root("mutation-ledger");
    let path = root.join("journal.jsonl");
    let journal = Journal::new(&path);
    let scope = stage_engine::journal::IdempotencyScope::new(502, "tests.run", "key-1");
    let begin = journal.mutation_begin(&scope, "hash-a", 100).unwrap();
    assert!(matches!(begin, MutationBegin::Execute { .. }));
    let pending = journal.pending_mutations().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].scope.key, "key-1");
    assert_eq!(pending[0].scope, scope);
    let pre = journal.mutation_begin(&scope, "hash-a", 101).unwrap();
    assert!(matches!(pre, MutationBegin::Pending { .. }));
    let conflict = journal.mutation_begin(&scope, "hash-b", 102).unwrap_err();
    assert_eq!(
        conflict.code,
        stage_core::error::ErrorCode::DaemonIdempotencyConflict
    );
    let outcome = serde_json::json!({"ok": false, "errors": [{"code": "daemon.state_stale"}]});
    journal
        .mutation_complete(&scope, outcome.clone(), 103)
        .unwrap();
    assert!(journal.pending_mutations().unwrap().is_empty());
    let reopened = Journal::new(&path);
    match reopened.mutation_begin(&scope, "hash-a", 104).unwrap() {
        MutationBegin::Replay(stored) => assert_eq!(stored, outcome),
        other => panic!("expected replay, got {other:?}"),
    }
    // Compaction retains the bounded mutation ledger record and replay outcome.
    for index in 0..8 {
        reopened
            .append_synced(&JournalEntry::new(
                200 + index,
                format!("op-{index}"),
                JournalEvent::Phase {
                    phase: String::from("execute"),
                },
            ))
            .unwrap();
    }
    reopened.compact(300).unwrap();
    match reopened.mutation_begin(&scope, "hash-a", 301).unwrap() {
        MutationBegin::Replay(stored) => assert_eq!(stored, outcome),
        other => panic!("expected compacted replay, got {other:?}"),
    }
    cleanup(&root);
}
