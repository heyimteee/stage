#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use stage_engine::journal::{Journal, JournalEntry, JournalEvent};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_root(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = std::env::temp_dir().join(format!(
        "stage-journal-{name}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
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
