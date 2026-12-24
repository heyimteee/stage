#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::result_large_err)]

use std::path::{Path, PathBuf};

use stage_core::error::ErrorCode;
use stage_core::lifecycle::StageState;
use stage_core::mode::ModeId;
use stage_engine::engine::{Engine, LifecycleRequest};
use stage_engine::locks::HostLease;
use stage_engine::roots::EngineRoots;
use stage_testkit::{FakeClock, FakeFaults, FakePlatform};

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(name: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "stage-lifecycle-{name}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            for sub in ["state", "runtime", "evidence", "runs"] {
                let dir = path.join(sub);
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        Self { path }
    }
}

impl std::ops::Deref for TempRoot {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            fn make_writable(path: &Path) {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(metadata) = std::fs::symlink_metadata(path) {
                    if metadata.is_dir() {
                        let _ignored =
                            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
                        if let Ok(entries) = std::fs::read_dir(path) {
                            for entry in entries.flatten() {
                                make_writable(&entry.path());
                            }
                        }
                    }
                }
            }
            make_writable(&self.path);
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "test cleanup of the temporary directory is best-effort"
        )]
        let _ = std::fs::remove_dir_all(&self.path);
        if self.path.exists() && !std::thread::panicking() {
            panic!("leaked temp root {}", self.path.display());
        }
    }
}

fn request(op_id: &str, stage: &str) -> LifecycleRequest {
    LifecycleRequest {
        op_id: op_id.to_owned(),
        stage: stage.to_owned(),
        mode: ModeId::Twin,
        owner: String::from("test-owner"),
        idempotency_scope: None,
        params_hash: format!("hash-{op_id}"),
        lease_ttl_secs: 60,
    }
}

#[test]
fn lifecycle_up_down_shot_input_and_repeat_are_clean() {
    let root = TempRoot::new("cycle");
    let platform = FakePlatform::new(1_790_000_000);
    let engine = Engine::new(EngineRoots::under(&root), platform.bundle());
    let up = engine.lifecycle_up(&request("up-1", "demo")).unwrap();
    assert_eq!(up.state, StageState::Ready);
    assert_eq!(up.runtime.viewer().generation, 1);
    assert_eq!(up.runtime.session().login_epoch, Some(1));
    let shot = engine.capture_viewer("demo", "screenshot").unwrap();
    assert!(!shot.bytes.is_empty());
    assert_eq!(platform.snapshot().capture_count, 1);
    let receipt = engine
        .deliver_input("demo", "input.click", serde_json::json!({"x": 10, "y": 20}))
        .unwrap();
    assert_eq!(receipt.delivered_events(), 1);
    assert_eq!(receipt.mechanism(), "fake-viewer-delivery");
    assert_eq!(platform.snapshot().input_events.len(), 1);
    let down = engine.lifecycle_down(&request("down-1", "demo")).unwrap();
    assert_eq!(down.state, StageState::Down);
    assert_eq!(down.cleanup.status, stage_core::error::CleanupStatus::Clean);
    assert!(!HostLease::new(engine.roots().host_lease_path()).exists());
    assert_eq!(platform.snapshot().viewer_start_count, 1);
    let up2 = engine.lifecycle_up(&request("up-2", "demo")).unwrap();
    assert_eq!(up2.state, StageState::Ready);
    assert_eq!(up2.runtime.viewer().generation, 2);
    let down2 = engine.lifecycle_down(&request("down-2", "demo")).unwrap();
    assert_eq!(down2.state, StageState::Down);
}

#[test]
fn black_frame_taints_session_requires_reset_and_clears_after_clean_down() {
    let root = TempRoot::new("taint");
    let platform = FakePlatform::new(1_790_000_000);
    let engine = Engine::new(EngineRoots::under(&root), platform.bundle());
    engine.lifecycle_up(&request("up-1", "demo")).unwrap();
    platform.set_faults(FakeFaults {
        fail_viewer_capture: true,
        ..FakeFaults::default()
    });
    let error = engine.capture_viewer("demo", "screenshot").unwrap_err();
    assert_eq!(error.code, ErrorCode::ViewerCaptureBroken);
    let runtime = engine.lifecycle_status("demo").unwrap();
    assert_eq!(runtime.state, StageState::Failed);
    assert!(runtime
        .session()
        .taint
        .iter()
        .any(|item| item == "viewer.capture_broken"));
    let again = engine.capture_viewer("demo", "screenshot").unwrap_err();
    assert_eq!(again.code, ErrorCode::SessionTainted);
    let up_again = engine.lifecycle_up(&request("up-2", "demo")).unwrap_err();
    assert_eq!(up_again.code, ErrorCode::SessionTainted);
    assert_eq!(up_again.details["requires_reset"], true);
    let down = engine.lifecycle_down(&request("down-1", "demo")).unwrap();
    assert_eq!(down.state, StageState::Down);
    assert!(down.runtime.session().taint.is_empty());
    assert_eq!(down.cleanup.status, stage_core::error::CleanupStatus::Clean);
    platform.set_faults(FakeFaults::default());
    let up = engine.lifecycle_up(&request("up-3", "demo")).unwrap();
    assert_eq!(up.state, StageState::Ready);
    assert!(up.runtime.session().taint.is_empty());
}

#[test]
fn recovery_reattaches_live_viewer_and_taints_lost_viewer_deterministically() {
    let root = TempRoot::new("reattach");
    let platform = FakePlatform::new(1_790_000_000);
    let engine = Engine::new(EngineRoots::under(&root), platform.bundle());
    engine.lifecycle_up(&request("up-1", "demo")).unwrap();
    let report = engine.recover(1_790_000_100, 600).unwrap();
    assert_eq!(report.viewer_recovery.len(), 1);
    assert_eq!(report.viewer_recovery[0].action, "reattached");
    assert!(report.viewer_recovery[0].tainted.is_none());
    let runtime = engine.lifecycle_status("demo").unwrap();
    assert_eq!(runtime.state, StageState::Ready);
    assert!(runtime.session().taint.is_empty());

    // Simulate the viewer gone after a daemon restart: recovery taints, never silently passes.
    platform.force_residual(false, false, true);
    let report = engine.recover(1_790_000_200, 600).unwrap();
    assert_eq!(report.viewer_recovery.len(), 1);
    assert_eq!(report.viewer_recovery[0].action, "tainted");
    assert_eq!(
        report.viewer_recovery[0].tainted.as_deref(),
        Some("viewer.dropped")
    );
    let runtime = engine.lifecycle_status("demo").unwrap();
    assert_eq!(runtime.state, StageState::Failed);
    assert!(runtime
        .session()
        .taint
        .iter()
        .any(|item| item == "viewer.dropped"));
    platform.force_residual(false, false, true);
    let repeat = engine.recover(1_790_000_300, 600).unwrap();
    assert!(repeat.viewer_recovery.is_empty());
    let down = engine.lifecycle_down(&request("down-1", "demo")).unwrap();
    assert_eq!(down.state, StageState::Down);
    assert!(down.runtime.session().taint.is_empty());
}

#[test]
fn failure_paths_leave_no_lease_session_viewer_or_pending_operation() {
    for (name, faults, expected) in [
        (
            "login",
            FakeFaults {
                fail_session_login: true,
                ..FakeFaults::default()
            },
            ErrorCode::SessionStartFailed,
        ),
        (
            "viewer-start",
            FakeFaults {
                fail_viewer_start: true,
                ..FakeFaults::default()
            },
            ErrorCode::ViewerDisconnected,
        ),
        (
            "viewer-ready",
            FakeFaults {
                fail_viewer_ready: true,
                ..FakeFaults::default()
            },
            ErrorCode::ViewerCaptureBroken,
        ),
    ] {
        let root = TempRoot::new(name);
        let platform = FakePlatform::new(1_790_000_000);
        platform.set_faults(faults);
        let engine = Engine::new(EngineRoots::under(&root), platform.bundle());
        let error = engine
            .lifecycle_up(&request("up-fail", "demo"))
            .unwrap_err();
        assert_eq!(error.code, expected, "{name}: {error:?}");
        let runtime = engine.lifecycle_status("demo").unwrap();
        assert_eq!(runtime.state, StageState::Failed, "{name}");
        assert!(
            !HostLease::new(engine.roots().host_lease_path()).exists(),
            "{name}"
        );
        for stage_lock in [false, true] {
            let lock = if stage_lock {
                stage_engine::locks::StageLock::new(&engine.roots().runtime_root, "demo").unwrap()
            } else {
                stage_engine::locks::StageLock::workspace(&engine.roots().runtime_root, "demo")
                    .unwrap()
            };
            assert!(
                lock.acquire(
                    "probe-owner",
                    "probe-op",
                    std::process::id(),
                    1_790_000_050,
                    &stage_engine::platform::SystemProcessProbe,
                )
                .is_ok(),
                "{name}: lock leaked (stage_lock={stage_lock})"
            );
        }
        // A tainted/failed up can be cleanly torn down with no residual leaks.
        let down = engine
            .lifecycle_down(&request("down-clean", "demo"))
            .unwrap();
        assert_eq!(down.state, StageState::Down, "{name}");
        assert_eq!(
            down.cleanup.status,
            stage_core::error::CleanupStatus::Clean,
            "{name}"
        );
    }
}

#[test]
fn lease_conflict_refuses_lifecycle_up_before_side_effects() {
    let root = TempRoot::new("lease");
    let clock: std::sync::Arc<dyn stage_engine::platform::Clock> =
        std::sync::Arc::new(FakeClock::new(1_790_000_000));
    let platform = FakePlatform::with_clock(clock);
    let engine = Engine::new(EngineRoots::under(&root), platform.bundle());
    let lease = HostLease::new(engine.roots().host_lease_path());
    lease
        .acquire(
            "other-owner",
            "other-op",
            "other-stage",
            "lifecycle",
            600,
            1_790_000_000,
            &stage_engine::platform::SystemProcessProbe,
        )
        .unwrap();
    let error = engine.lifecycle_up(&request("up", "demo")).unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyLeaseConflict);
    assert_eq!(platform.snapshot().session_login_count, 0);
    assert_eq!(platform.snapshot().viewer_start_count, 0);
    assert!(!platform.snapshot().account_verified);
    lease.release("other-owner", "other-op").unwrap();
}

#[test]
fn cleanup_step_failure_returns_cleanup_code_and_retains_host_lease() {
    let root = TempRoot::new("cleanup-step");
    let platform = FakePlatform::new(1_790_000_000);
    let engine = Engine::new(EngineRoots::under(&root), platform.bundle());
    engine.lifecycle_up(&request("up", "demo")).unwrap();
    platform.set_faults(FakeFaults {
        fail_helper_restore: true,
        ..FakeFaults::default()
    });
    let error = engine.lifecycle_down(&request("down", "demo")).unwrap_err();
    assert_eq!(error.code, ErrorCode::CleanupLabelRestoreFailed);
    assert_eq!(error.class, stage_core::error::ErrorClass::CleanupFailure);
    assert_eq!(error.code.exit(), 70);
    assert!(
        HostLease::new(engine.roots().host_lease_path()).exists(),
        "unverified cleanup must retain the host lease"
    );
    let runtime = engine.lifecycle_status("demo").unwrap();
    assert_eq!(runtime.state, StageState::Failed);
    assert!(engine
        .roots()
        .pending_cleanup_dir()
        .join("down.json")
        .exists());
}

#[test]
fn up_snapshots_baseline_and_down_restores_same_epoch_or_refuses() {
    use stage_engine::platform::HelperOperation;

    let root = TempRoot::new("baseline-epoch");
    let platform = FakePlatform::new(1_790_000_000);
    let engine = Engine::new(EngineRoots::under(&root), platform.bundle());
    let up = engine.lifecycle_up(&request("up-1", "demo")).unwrap();
    assert_eq!(up.state, StageState::Ready);
    assert_eq!(
        up.runtime.session().baseline_epoch,
        Some(1),
        "snapshot epoch is persisted in the runtime/journal on up"
    );
    let snap = platform.snapshot();
    assert!(snap.baseline_snapshotted);
    assert_eq!(
        snap.helper_invocations.first(),
        Some(&HelperOperation::SnapshotBaseline),
        "baseline snapshot must be the first helper mutation in up"
    );
    assert!(
        !snap
            .helper_invocations
            .contains(&HelperOperation::RestoreBaseline)
            || snap
                .helper_invocations
                .iter()
                .filter(|op| **op == HelperOperation::RestoreBaseline)
                .count()
                <= 1
    );
    let down = engine.lifecycle_down(&request("down-1", "demo")).unwrap();
    assert_eq!(down.state, StageState::Down);
    assert_eq!(down.runtime.session().baseline_epoch, None);
    let snap = platform.snapshot();
    assert!(snap.baseline_restored);
    assert!(snap
        .helper_invocations
        .contains(&HelperOperation::RestoreBaseline));
    assert!(snap
        .helper_invocations
        .contains(&HelperOperation::VerifyBaseline));

    // Crash after snapshot before session ready: baseline epoch persisted, down restores.
    let root = TempRoot::new("baseline-crash-between");
    let platform = FakePlatform::new(1_790_000_000);
    let engine = Engine::new(EngineRoots::under(&root), platform.bundle());
    platform.set_faults(FakeFaults {
        fail_prepare: true,
        ..FakeFaults::default()
    });
    assert!(engine.lifecycle_up(&request("up-crash", "demo")).is_err());
    let failed = engine.lifecycle_status("demo").unwrap();
    assert_eq!(failed.state, StageState::Failed);
    assert_eq!(failed.session().baseline_epoch, Some(1));
    platform.set_faults(FakeFaults::default());
    let recovered = engine
        .lifecycle_down(&request("down-crash", "demo"))
        .unwrap();
    assert_eq!(recovered.state, StageState::Down);
    assert_eq!(recovered.runtime.session().baseline_epoch, None);
    assert_eq!(
        recovered.cleanup.status,
        stage_core::error::CleanupStatus::Clean
    );

    // No snapshot for the session epoch: down-restore fails closed with recovery required.
    let root = TempRoot::new("baseline-missing");
    let platform = FakePlatform::new(1_790_000_000);
    let engine = Engine::new(EngineRoots::under(&root), platform.bundle());
    platform.set_faults(FakeFaults {
        fail_helper_snapshot: true,
        ..FakeFaults::default()
    });
    let failed = engine
        .lifecycle_up(&request("up-no-snapshot", "demo"))
        .unwrap_err();
    assert_eq!(failed.code, ErrorCode::HostHelperUnavailable);
    platform.set_faults(FakeFaults::default());
    let refused = engine
        .lifecycle_down(&request("down-no-snapshot", "demo"))
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::DaemonRecoveryRequired);
    assert_eq!(refused.details["requires_recovery"], true);
}
