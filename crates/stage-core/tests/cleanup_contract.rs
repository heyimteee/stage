#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use stage_core::error::{CleanupReport, CleanupStep, ResidualState};

#[test]
fn unprobed_or_partial_residuals_never_grade_as_clean() {
    assert!(!ResidualState::default().verified_clean());
    let clean = ResidualState::clean();
    assert!(clean.verified_clean());
    assert!(!clean.has_unprobed());

    let mut partial = clean.clone();
    partial.machine_state_drift = None;
    assert!(!partial.verified_clean());
    assert!(partial.has_unprobed());
    let report = CleanupReport::clean(vec![CleanupStep::ok("cleanup")], partial);
    assert!(!report.verified);
    assert!(!report.effective_verified());
    assert!(!report.success_ok());

    let mut dirty = clean.clone();
    dirty.labels_restored = Some(false);
    assert!(!dirty.verified_clean());
    let report = CleanupReport::clean(vec![CleanupStep::ok("cleanup")], dirty);
    assert!(!report.effective_verified());
    assert!(!report.success_ok());

    let report = CleanupReport::clean(vec![CleanupStep::ok("cleanup")], clean);
    assert!(report.verified);
    assert!(report.effective_verified());
    assert!(report.success_ok());
}
