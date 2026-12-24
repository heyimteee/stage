#![allow(clippy::result_large_err)]

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

use crate::error::{ErrorCode, Phase, StageError};
use crate::mode::ModeId;

pub const STAGE_RUNTIME_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StageState {
    Idle,
    Down,
    Starting,
    Up,
    Ready,
    Running,
    Stopping,
    Failed,
    Recovering,
}

impl StageState {
    pub const ALL: &'static [StageState] = &[
        StageState::Idle,
        StageState::Down,
        StageState::Starting,
        StageState::Up,
        StageState::Ready,
        StageState::Running,
        StageState::Stopping,
        StageState::Failed,
        StageState::Recovering,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            StageState::Idle => "idle",
            StageState::Down => "down",
            StageState::Starting => "starting",
            StageState::Up => "up",
            StageState::Ready => "ready",
            StageState::Running => "running",
            StageState::Stopping => "stopping",
            StageState::Failed => "failed",
            StageState::Recovering => "recovering",
        }
    }

    pub const fn accepts_jobs(self) -> bool {
        matches!(self, StageState::Ready | StageState::Running)
    }
}

impl fmt::Display for StageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for StageState {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let normalized = value.trim().to_ascii_lowercase();
        StageState::ALL
            .iter()
            .copied()
            .find(|state| state.as_str() == normalized)
            .ok_or_else(|| format!("unknown stage state '{value}'"))
    }
}

impl Serialize for StageState {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for StageState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse::<StageState>().map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LifecycleEvent {
    Up,
    Destroy,
    Repair,
    Reset,
    SessionAcquired,
    Ready,
    JobAdmitted,
    JobFinished,
    Down,
    HealthViolation,
    SessionFailed,
    Rollback,
    CleanupVerified,
    DestroyVerified,
    CleanupFailed,
    Recover,
    DownFromFailed,
    HealthRecoverable,
    RecoveryCompleteNoSession,
    RecoveryReady,
    RecoveryFailed,
}

impl LifecycleEvent {
    pub const ALL: &'static [LifecycleEvent] = &[
        LifecycleEvent::Up,
        LifecycleEvent::Destroy,
        LifecycleEvent::Repair,
        LifecycleEvent::Reset,
        LifecycleEvent::SessionAcquired,
        LifecycleEvent::Ready,
        LifecycleEvent::JobAdmitted,
        LifecycleEvent::JobFinished,
        LifecycleEvent::Down,
        LifecycleEvent::HealthViolation,
        LifecycleEvent::SessionFailed,
        LifecycleEvent::Rollback,
        LifecycleEvent::CleanupVerified,
        LifecycleEvent::DestroyVerified,
        LifecycleEvent::CleanupFailed,
        LifecycleEvent::Recover,
        LifecycleEvent::DownFromFailed,
        LifecycleEvent::HealthRecoverable,
        LifecycleEvent::RecoveryCompleteNoSession,
        LifecycleEvent::RecoveryReady,
        LifecycleEvent::RecoveryFailed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            LifecycleEvent::Up => "up",
            LifecycleEvent::Destroy => "destroy",
            LifecycleEvent::Repair => "repair",
            LifecycleEvent::Reset => "reset",
            LifecycleEvent::SessionAcquired => "session_acquired",
            LifecycleEvent::Ready => "ready",
            LifecycleEvent::JobAdmitted => "job_admitted",
            LifecycleEvent::JobFinished => "job_finished",
            LifecycleEvent::Down => "down",
            LifecycleEvent::HealthViolation => "health_violation",
            LifecycleEvent::SessionFailed => "session_failed",
            LifecycleEvent::Rollback => "rollback",
            LifecycleEvent::CleanupVerified => "cleanup_verified",
            LifecycleEvent::DestroyVerified => "destroy_verified",
            LifecycleEvent::CleanupFailed => "cleanup_failed",
            LifecycleEvent::Recover => "recover",
            LifecycleEvent::DownFromFailed => "down_from_failed",
            LifecycleEvent::HealthRecoverable => "health_recoverable",
            LifecycleEvent::RecoveryCompleteNoSession => "recovery_complete_no_session",
            LifecycleEvent::RecoveryReady => "recovery_ready",
            LifecycleEvent::RecoveryFailed => "recovery_failed",
        }
    }
}

impl fmt::Display for LifecycleEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for LifecycleEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LifecycleEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        LifecycleEvent::ALL
            .iter()
            .copied()
            .find(|event| event.as_str() == text)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown lifecycle event '{text}'")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionRule {
    pub from: StageState,
    pub event: LifecycleEvent,
    pub to: StageState,
}

use LifecycleEvent::{
    CleanupFailed, CleanupVerified, Destroy, DestroyVerified, Down, DownFromFailed,
    HealthRecoverable, HealthViolation, JobAdmitted, JobFinished, Ready as ReadyEvent, Recover,
    RecoveryCompleteNoSession, RecoveryFailed, RecoveryReady, Repair, Reset, Rollback,
    SessionAcquired, SessionFailed, Up as UpEvent,
};
use StageState::{
    Down as DownState, Failed, Idle, Ready as ReadyState, Recovering, Running, Starting, Stopping,
    Up,
};

pub const TRANSITIONS: &[TransitionRule] = &[
    TransitionRule {
        from: Idle,
        event: UpEvent,
        to: Starting,
    },
    TransitionRule {
        from: Idle,
        event: Destroy,
        to: Stopping,
    },
    TransitionRule {
        from: Idle,
        event: Repair,
        to: Recovering,
    },
    TransitionRule {
        from: DownState,
        event: UpEvent,
        to: Starting,
    },
    TransitionRule {
        from: DownState,
        event: Reset,
        to: Recovering,
    },
    TransitionRule {
        from: DownState,
        event: Destroy,
        to: Stopping,
    },
    TransitionRule {
        from: Starting,
        event: SessionAcquired,
        to: Up,
    },
    TransitionRule {
        from: Up,
        event: ReadyEvent,
        to: ReadyState,
    },
    TransitionRule {
        from: Starting,
        event: SessionFailed,
        to: Failed,
    },
    TransitionRule {
        from: Up,
        event: SessionFailed,
        to: Failed,
    },
    TransitionRule {
        from: Starting,
        event: Rollback,
        to: Recovering,
    },
    TransitionRule {
        from: Up,
        event: Rollback,
        to: Recovering,
    },
    TransitionRule {
        from: ReadyState,
        event: JobAdmitted,
        to: Running,
    },
    TransitionRule {
        from: ReadyState,
        event: Down,
        to: Stopping,
    },
    TransitionRule {
        from: ReadyState,
        event: HealthViolation,
        to: Failed,
    },
    TransitionRule {
        from: ReadyState,
        event: HealthRecoverable,
        to: Recovering,
    },
    TransitionRule {
        from: Running,
        event: JobFinished,
        to: ReadyState,
    },
    TransitionRule {
        from: Running,
        event: HealthViolation,
        to: Failed,
    },
    TransitionRule {
        from: Running,
        event: HealthRecoverable,
        to: Recovering,
    },
    TransitionRule {
        from: Running,
        event: DownFromFailed,
        to: Stopping,
    },
    TransitionRule {
        from: Stopping,
        event: CleanupVerified,
        to: DownState,
    },
    TransitionRule {
        from: Stopping,
        event: DestroyVerified,
        to: Idle,
    },
    TransitionRule {
        from: Stopping,
        event: CleanupFailed,
        to: Failed,
    },
    TransitionRule {
        from: Failed,
        event: Recover,
        to: Recovering,
    },
    TransitionRule {
        from: Failed,
        event: DownFromFailed,
        to: Stopping,
    },
    TransitionRule {
        from: DownState,
        event: RecoveryFailed,
        to: Failed,
    },
    TransitionRule {
        from: Idle,
        event: RecoveryFailed,
        to: Failed,
    },
    TransitionRule {
        from: Recovering,
        event: RecoveryCompleteNoSession,
        to: DownState,
    },
    TransitionRule {
        from: Recovering,
        event: RecoveryReady,
        to: ReadyState,
    },
    TransitionRule {
        from: Recovering,
        event: RecoveryFailed,
        to: Failed,
    },
];

pub fn transition(
    from: StageState,
    event: LifecycleEvent,
) -> std::result::Result<StageState, StageError> {
    TRANSITIONS
        .iter()
        .find(|rule| rule.from == from && rule.event == event)
        .map(|rule| rule.to)
        .ok_or_else(|| {
            let mut error = StageError::new(
                ErrorCode::LifecycleInvalidTransition,
                Phase::Preflight,
                format!("lifecycle transition from '{from}' via '{event}' is not allowed"),
            );
            error.details = serde_json::json!({
                "from": from.as_str(),
                "event": event.as_str(),
                "allowed_events": TRANSITIONS
                    .iter()
                    .filter(|rule| rule.from == from)
                    .map(|rule| rule.event.as_str())
                    .collect::<Vec<_>>(),
            });
            error
        })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SessionRuntime {
    #[serde(default)]
    pub login_epoch: Option<u64>,
    #[serde(default)]
    pub taint: Vec<String>,
    /// Runtime epoch at which the root helper baseline snapshot for this stage session was
    /// recorded; restore is refused if this is absent.
    #[serde(default)]
    pub baseline_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ViewerRuntime {
    pub generation: u64,
    pub owner_pid: Option<u32>,
    pub connected_since: Option<u64>,
    pub capture_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BareGuardRuntime {
    pub baseline_hash: String,
    pub restored: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeError {
    pub code: ErrorCode,
    pub step: String,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageRuntime {
    pub schema_version: u32,
    pub stage: String,
    pub state: StageState,
    pub epoch: u64,
    pub active_op: Option<String>,
    #[serde(default)]
    session: SessionRuntime,
    #[serde(default)]
    viewer: ViewerRuntime,
    #[serde(default)]
    pub profile_hash: Option<String>,
    #[serde(default)]
    pub sip_posture: Option<String>,
    #[serde(default)]
    pub bare_guard: Option<BareGuardRuntime>,
    #[serde(default)]
    mode: Option<ModeId>,
    #[serde(default)]
    last_error: Option<RuntimeError>,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TransitionPayload {
    pub session_login_epoch: Option<u64>,
    pub viewer: Option<ViewerRuntime>,
    pub last_error: Option<RuntimeError>,
    pub mode: Option<ModeId>,
    pub session_taint: Option<String>,
    pub clear_taint: bool,
    pub baseline_epoch: Option<u64>,
    pub clear_baseline: bool,
}

impl StageRuntime {
    pub fn new(stage: impl Into<String>, now_unix: u64) -> Self {
        Self {
            schema_version: STAGE_RUNTIME_SCHEMA_VERSION,
            stage: stage.into(),
            state: StageState::Idle,
            epoch: 0,
            active_op: None,
            session: SessionRuntime::default(),
            viewer: ViewerRuntime::default(),
            profile_hash: None,
            sip_posture: None,
            bare_guard: None,
            mode: None,
            last_error: None,
            updated_at_unix: now_unix,
        }
    }

    pub fn session(&self) -> &SessionRuntime {
        &self.session
    }

    pub fn viewer(&self) -> &ViewerRuntime {
        &self.viewer
    }

    pub fn last_error(&self) -> Option<&RuntimeError> {
        self.last_error.as_ref()
    }

    pub fn mode(&self) -> Option<ModeId> {
        self.mode
    }

    pub fn next(
        &self,
        event: LifecycleEvent,
        op_id: &str,
        expected_epoch: u64,
        now_unix: u64,
    ) -> std::result::Result<StageRuntime, StageError> {
        self.next_with_payload(
            event,
            op_id,
            expected_epoch,
            now_unix,
            TransitionPayload::default(),
        )
    }

    pub fn next_with_payload(
        &self,
        event: LifecycleEvent,
        op_id: &str,
        expected_epoch: u64,
        now_unix: u64,
        payload: TransitionPayload,
    ) -> std::result::Result<StageRuntime, StageError> {
        if self.epoch != expected_epoch {
            let mut error = StageError::new(
                ErrorCode::DaemonStateStale,
                Phase::Preflight,
                format!(
                    "stale stage epoch for '{}': expected {}, current {}",
                    self.stage, expected_epoch, self.epoch
                ),
            );
            error.details = serde_json::json!({
                "stage": self.stage,
                "expected_epoch": expected_epoch,
                "current_epoch": self.epoch,
            });
            return Err(error);
        }
        if let Some(active) = self.active_op.as_deref() {
            if active != op_id {
                let mut error = StageError::new(
                    ErrorCode::DaemonBusy,
                    Phase::Preflight,
                    format!(
                        "stage '{}' already has active operation '{}'",
                        self.stage, active
                    ),
                );
                error.details = serde_json::json!({
                    "stage": self.stage,
                    "active_op": active,
                    "requested_op": op_id,
                });
                return Err(error);
            }
        }
        let next_state = transition(self.state, event)?;
        let mut next = self.clone();
        next.state = next_state;
        next.epoch = self.epoch.saturating_add(1);
        next.active_op = match next_state {
            Idle | DownState | Failed | ReadyState => None,
            _ => Some(op_id.to_owned()),
        };
        next.updated_at_unix = now_unix;
        if let Some(epoch) = payload.session_login_epoch {
            next.session.login_epoch = Some(epoch);
        }
        if let Some(viewer) = payload.viewer {
            next.viewer = viewer;
        }
        if let Some(last_error) = payload.last_error {
            next.last_error = Some(last_error);
        }
        if let Some(mode) = payload.mode {
            next.mode = Some(mode);
        }
        if let Some(taint) = payload.session_taint {
            if !taint.is_empty() && !next.session.taint.iter().any(|item| item == &taint) {
                next.session.taint.push(taint);
            }
        }
        if payload.clear_taint {
            next.session.taint.clear();
        }
        if let Some(epoch) = payload.baseline_epoch {
            next.session.baseline_epoch = Some(epoch);
        }
        if payload.clear_baseline {
            next.session.baseline_epoch = None;
        }
        Ok(next)
    }
}
