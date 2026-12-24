#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use stage_platform::daemon_log::DaemonLog;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static LIVE_ROOTS: AtomicU64 = AtomicU64::new(0);

struct TempRoot {
    path: PathBuf,
}

impl std::ops::Deref for TempRoot {
    type Target = Path;
    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        if self.path.exists() {
            cleanup(&self.path);
        }
        LIVE_ROOTS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn temp_root(name: &str) -> TempRoot {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "stage-daemon-log-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    LIVE_ROOTS.fetch_add(1, Ordering::SeqCst);
    TempRoot { path: root }
}

fn cleanup(root: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "test cleanup of the temporary directory is best-effort and has no error channel"
    )]
    let _ = fs::remove_dir_all(root);
}

fn log_files(root: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(root.join("logs"))
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    files.sort();
    files
}

#[test]
fn structured_ndjson_logs_rotate_boundedly_and_redact_at_write_and_read() {
    let root = temp_root("rotate");
    let user_path = format!("/{}/{}", "Users", "alice");
    let email = format!("{}@{}", "a", "example.test");
    let log = DaemonLog::new(&root, 220, 2);
    for index in 0..12u64 {
        log.record(
            1_790_000_000 + index,
            "info",
            "daemon",
            "matrix.event",
            Some("run-test"),
            Some("corr-1"),
            None,
            &format!(
                "secret sk-canary-0123456789 path {user_path}/private email {email} index={index}"
            ),
        )
        .unwrap();
    }
    let files = log_files(&root);
    assert!(files.len() >= 2, "log should rotate: {files:?}");
    let archive_count = files
        .iter()
        .filter(|path| {
            path.file_name()
                .map(|name| {
                    let name = name.to_string_lossy();
                    name.starts_with("daemon.") && name != "daemon.ndjson"
                })
                .unwrap_or(false)
        })
        .count();
    assert!(
        archive_count <= 2,
        "archive retention bound exceeded: {files:?}"
    );
    assert!(files.iter().any(|path| path
        .file_name()
        .map(|name| name == "daemon.ndjson")
        .unwrap_or(false)));
    for file in &files {
        let text = fs::read_to_string(file).unwrap_or_default();
        for forbidden in ["sk-canary", user_path.as_str(), email.as_str()] {
            assert!(
                !text.contains(forbidden),
                "log leaked {forbidden} in {file:?}"
            );
        }
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(value["component"], "daemon");
            assert_eq!(value["event"], "matrix.event");
            assert!(value["timestamp"].as_str().unwrap().ends_with('Z'));
            assert!(value["message"].as_str().unwrap().contains("index="));
        }
    }
    let tail = log.tail(5).unwrap();
    assert_eq!(tail.len(), 5);
    for line in &tail {
        let text = serde_json::to_string(line).unwrap();
        assert!(!text.contains("sk-canary"));
        assert!(!text.contains(&user_path));
    }
    drop(root);
    assert_eq!(LIVE_ROOTS.load(Ordering::SeqCst), 0, "leaked log test root");
}
