#[cfg(test)]
mod tests {
    use stage_platform::daemon_log::DaemonLog;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    thread_local! {
        static LIVE_ROOTS: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    }

    fn redactor_fixture() -> stage_core::redact::Redactor {
        stage_core::redact::Redactor::for_single_user("stage-test", "/tmp/stage-test-home")
            .expect("redactor")
    }

    fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
        let tracker = LIVE_ROOTS.with(Arc::clone);
        stage_test_support::short_temp_root_tracked(tracker).unwrap()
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
        let log = DaemonLog::new(&root, 220, 2, redactor_fixture());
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
        assert_eq!(
            LIVE_ROOTS.with(|count| count.load(Ordering::SeqCst)),
            0,
            "leaked log test root"
        );
    }

    #[test]
    fn rotation_never_overwrites_colliding_archive_names() {
        let root = temp_root("collision");
        let logs = root.join("logs");
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&logs)
                .unwrap();
        }
        let colliding = logs.join("daemon.100-0001.ndjson");
        fs::write(&colliding, "{\"sentinel\":true}\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&colliding, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let log = DaemonLog::new(&root, 1024, 8, redactor_fixture());
        for index in 0..6 {
            log.record(
                100,
                "info",
                "daemon",
                "matrix.collision",
                None,
                None,
                None,
                &format!("collision line {index} {}", "x".repeat(420)),
            )
            .unwrap();
        }
        assert_eq!(
            fs::read_to_string(&colliding).unwrap(),
            "{\"sentinel\":true}\n",
            "colliding archive was overwritten"
        );
        let files = log_files(&root);
        let names: Vec<String> = files
            .iter()
            .filter_map(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().any(|name| name == "daemon.ndjson"),
            "{names:?}"
        );
        assert!(
            names
                .iter()
                .any(|name| name != "daemon.ndjson" && name.starts_with("daemon.100-")),
            "{names:?}"
        );
        let unique: std::collections::BTreeSet<&String> = names.iter().collect();
        assert_eq!(
            unique.len(),
            names.len(),
            "duplicate archive names: {names:?}"
        );
        let tail = log.tail(20).unwrap();
        assert!(tail.len() >= 6, "rotation lost lines: {}", tail.len());
        drop(root);
        assert_eq!(
            LIVE_ROOTS.with(|count| count.load(Ordering::SeqCst)),
            0,
            "leaked log test root"
        );
    }
}
