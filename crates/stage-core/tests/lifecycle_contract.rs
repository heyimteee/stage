#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use stage_core::error::{ErrorClass, ErrorCode, Phase};
use stage_core::lifecycle::{
    transition, LifecycleEvent, StageRuntime, StageState, ViewerRuntime, TRANSITIONS,
};

#[test]
fn canonical_nine_states_and_transition_table_are_data_driven() {
    let states = [
        "idle",
        "down",
        "starting",
        "up",
        "ready",
        "running",
        "stopping",
        "failed",
        "recovering",
    ];
    assert_eq!(StageState::ALL.len(), 9);
    for (state, name) in StageState::ALL.iter().zip(states) {
        assert_eq!(state.as_str(), name);
        assert_eq!(
            serde_json::to_value(state).unwrap(),
            Value::String(name.into())
        );
        assert_eq!(name.parse::<StageState>().unwrap(), *state);
    }

    assert!(TRANSITIONS.len() >= 20);
    for rule in TRANSITIONS {
        let to = transition(rule.from, rule.event).unwrap();
        assert_eq!(to, rule.to);
    }
}

#[test]
fn lifecycle_transitions_cover_area_04_paths_and_reject_invalid_before_side_effects() {
    let valid = [
        (StageState::Idle, LifecycleEvent::Up, StageState::Starting),
        (
            StageState::Idle,
            LifecycleEvent::Destroy,
            StageState::Stopping,
        ),
        (
            StageState::Idle,
            LifecycleEvent::Repair,
            StageState::Recovering,
        ),
        (StageState::Down, LifecycleEvent::Up, StageState::Starting),
        (
            StageState::Down,
            LifecycleEvent::Reset,
            StageState::Recovering,
        ),
        (
            StageState::Down,
            LifecycleEvent::Destroy,
            StageState::Stopping,
        ),
        (
            StageState::Starting,
            LifecycleEvent::SessionAcquired,
            StageState::Up,
        ),
        (StageState::Up, LifecycleEvent::Ready, StageState::Ready),
        (
            StageState::Starting,
            LifecycleEvent::SessionFailed,
            StageState::Failed,
        ),
        (
            StageState::Up,
            LifecycleEvent::SessionFailed,
            StageState::Failed,
        ),
        (
            StageState::Starting,
            LifecycleEvent::Rollback,
            StageState::Recovering,
        ),
        (
            StageState::Up,
            LifecycleEvent::Rollback,
            StageState::Recovering,
        ),
        (
            StageState::Ready,
            LifecycleEvent::JobAdmitted,
            StageState::Running,
        ),
        (
            StageState::Ready,
            LifecycleEvent::Down,
            StageState::Stopping,
        ),
        (
            StageState::Ready,
            LifecycleEvent::HealthViolation,
            StageState::Failed,
        ),
        (
            StageState::Ready,
            LifecycleEvent::HealthRecoverable,
            StageState::Recovering,
        ),
        (
            StageState::Running,
            LifecycleEvent::JobFinished,
            StageState::Ready,
        ),
        (
            StageState::Running,
            LifecycleEvent::HealthViolation,
            StageState::Failed,
        ),
        (
            StageState::Running,
            LifecycleEvent::HealthRecoverable,
            StageState::Recovering,
        ),
        (
            StageState::Running,
            LifecycleEvent::DownFromFailed,
            StageState::Stopping,
        ),
        (
            StageState::Stopping,
            LifecycleEvent::CleanupVerified,
            StageState::Down,
        ),
        (
            StageState::Stopping,
            LifecycleEvent::DestroyVerified,
            StageState::Idle,
        ),
        (
            StageState::Stopping,
            LifecycleEvent::CleanupFailed,
            StageState::Failed,
        ),
        (
            StageState::Failed,
            LifecycleEvent::Recover,
            StageState::Recovering,
        ),
        (
            StageState::Failed,
            LifecycleEvent::DownFromFailed,
            StageState::Stopping,
        ),
        (
            StageState::Recovering,
            LifecycleEvent::RecoveryCompleteNoSession,
            StageState::Down,
        ),
        (
            StageState::Recovering,
            LifecycleEvent::RecoveryReady,
            StageState::Ready,
        ),
        (
            StageState::Recovering,
            LifecycleEvent::RecoveryFailed,
            StageState::Failed,
        ),
    ];
    for (from, event, to) in valid {
        assert_eq!(transition(from, event).unwrap(), to, "{from:?} + {event:?}");
    }

    for from in StageState::ALL {
        for event in LifecycleEvent::ALL {
            let listed = TRANSITIONS
                .iter()
                .any(|rule| rule.from == *from && rule.event == *event);
            match transition(*from, *event) {
                Ok(to) => {
                    assert!(
                        listed,
                        "transition {from:?} + {event:?} -> {to:?} missing from table"
                    );
                }
                Err(error) => {
                    assert!(!listed, "listed transition {from:?} + {event:?} refused");
                    assert_eq!(error.code, ErrorCode::LifecycleInvalidTransition);
                    assert_eq!(error.class, ErrorClass::PolicyRefusal);
                    assert_eq!(error.phase, Phase::Preflight);
                    assert_eq!(error.code.exit(), 97);
                    assert!(!error.retryable);
                }
            }
        }
    }
    let error = transition(StageState::Ready, LifecycleEvent::Up).unwrap_err();
    assert_eq!(error.code.as_str(), "lifecycle.invalid_transition");
    assert_eq!(
        error.details["from"],
        Value::String("ready".into()),
        "{:?}",
        error.details
    );
    assert_eq!(error.details["event"], "up");
}

#[test]
fn runtime_reducer_persists_state_epoch_guards_and_clears_active_op_when_down() {
    let runtime = StageRuntime::new("demo", 100);
    assert_eq!(runtime.schema_version, 1);
    assert_eq!(runtime.stage, "demo");
    assert_eq!(runtime.state, StageState::Idle);
    assert_eq!(runtime.epoch, 0);
    assert_eq!(runtime.active_op, None);
    assert_eq!(
        *runtime.viewer(),
        ViewerRuntime {
            generation: 0,
            owner_pid: None,
            connected_since: None,
            capture_ok: false,
        }
    );

    let starting = runtime
        .next(LifecycleEvent::Up, "op-1", runtime.epoch, 101)
        .unwrap();
    assert_eq!(starting.state, StageState::Starting);
    assert_eq!(starting.epoch, 1);
    assert_eq!(starting.active_op.as_deref(), Some("op-1"));
    assert_eq!(starting.updated_at_unix, 101);

    let up = starting
        .next(LifecycleEvent::SessionAcquired, "op-1", starting.epoch, 102)
        .unwrap();
    assert_eq!(up.state, StageState::Up);
    assert_eq!(up.epoch, 2);

    let stale = up
        .next(LifecycleEvent::Ready, "op-1", starting.epoch, 103)
        .unwrap_err();
    assert_eq!(stale.code, ErrorCode::DaemonStateStale);
    assert_eq!(
        up.state,
        StageState::Up,
        "stale epoch must not mutate runtime"
    );
    assert_eq!(up.epoch, 2);

    let other_op = up
        .next(LifecycleEvent::Ready, "op-2", up.epoch, 103)
        .unwrap_err();
    assert_eq!(other_op.code, ErrorCode::DaemonBusy);
    assert_eq!(other_op.details["active_op"], "op-1");

    let invalid = up
        .next(LifecycleEvent::JobAdmitted, "op-1", up.epoch, 104)
        .unwrap_err();
    assert_eq!(invalid.code, ErrorCode::LifecycleInvalidTransition);
    assert_eq!(up.state, StageState::Up);

    let ready = up
        .next(LifecycleEvent::Ready, "op-1", up.epoch, 104)
        .unwrap();
    let running = ready
        .next(LifecycleEvent::JobAdmitted, "op-1", ready.epoch, 105)
        .unwrap();
    assert_eq!(running.state, StageState::Running);
    let ready_again = running
        .next(LifecycleEvent::JobFinished, "op-1", running.epoch, 106)
        .unwrap();
    let stopping = ready_again
        .next(LifecycleEvent::Down, "op-1", ready_again.epoch, 107)
        .unwrap();
    let down = stopping
        .next(LifecycleEvent::CleanupVerified, "op-1", stopping.epoch, 108)
        .unwrap();
    assert_eq!(down.state, StageState::Down);
    assert_eq!(down.active_op, None);
    assert_eq!(down.epoch, 7);

    let json = serde_json::to_value(&down).unwrap();
    assert_eq!(json["state"], "down");
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["active_op"], Value::Null);
    let round_trip: StageRuntime = serde_json::from_value(json).unwrap();
    assert_eq!(round_trip, down);
}
